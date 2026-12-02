package etcd

import (
	"context"
	"errors"
	"math"
	"reflect"
	"strconv"
	"strings"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/observability"
)

func (s *Store) reconcileOPNsenseScope(ctx context.Context, target routedDeploymentTarget, plan compiler.OPNsenseNativePlan) (bool, error) {
	work, head := target.work, s.writer.head
	scope := domain.NodeRecoveryScope{TenantID: work.TenantID, NodeID: plan.NodeID, NamespaceID: plan.NamespaceID}
	if _, static := head.routedSigner(scope); !static && plan.Policy != nil {
		scoped, err := s.enrolledOPNsensePolicyStore(ctx, scope, work.ResourceID, "", false)
		if err != nil {
			return false, err
		}
		return scoped.reconcileOPNsenseScope(ctx, target, plan)
	}
	p := domain.OPNsensePlanPermit{NodeRecoveryScope: scope, AuthorityEpoch: head.Epoch, AuthorityGeneration: head.Generation,
		NodeFence: 1, ReleaseResourceID: work.ResourceID, ReleaseWorkID: work.WorkID, TargetRevision: work.Revision,
		InputGeneration: target.inputGeneration, PlanHash: work.PlanHash, ArtifactDigest: work.ArtifactDigest, Leases: opnsensePlanLeases(plan)}
	if !activeOPNsensePermitScope(p, head) {
		return false, ErrRoutedSchedule
	}
	key, _ := opnsenseAssignmentKeys(s.root, scope, "")
	_, watermark := opnsenseReceiptKeys(s.root, scope, "")
	snapshot, err := s.txn(ctx).Then(clientv3.OpGet(key), clientv3.OpGet(watermark)).Commit()
	if err != nil {
		return false, err
	}
	rows, err := transactionReads(snapshot.Responses, 2)
	if err != nil {
		return false, ErrRoutedSchedule
	}
	current, installed := rows[0], rows[1]
	guards := []clientv3.Cmp{recordCondition(key, current), recordCondition(watermark, installed)}
	now := time.Now()
	if current == nil && installed != nil {
		return false, ErrRoutedSchedule
	}
	if current != nil {
		pinned, valid := decodeOPNsenseRecord(current, scope)
		old := pinned.Permit
		if !valid || !activeOPNsensePermitScope(old, head) || old.NodeFence == math.MaxUint64 ||
			old.ReleaseResourceID != p.ReleaseResourceID || old.TargetRevision > p.TargetRevision {
			return false, ErrRoutedSchedule
		}
		_, priorOperation := opnsenseAssignmentKeys(s.root, scope, old.OperationID)
		prior, err := s.txn(ctx).If(guards...).Then(clientv3.OpGet(priorOperation)).Commit()
		if err != nil || !prior.Succeeded {
			return false, ErrRoutedSchedule
		}
		operations, err := transactionReads(prior.Responses, 1)
		if err != nil || !sameDurableAssignment(current, operations[0]) {
			return false, ErrRoutedSchedule
		}
		guards = append(guards, recordCondition(priorOperation, operations[0]))
		confirmed := false
		if installed != nil {
			receipt, valid := decodeOPNsenseReceipt(installed, head, scope)
			base := receipt.Installation.Permit
			confirmed = reflect.DeepEqual(base, old)
			if !valid || !confirmed && !opnsenseReceiptPrecedes(base, old) ||
				confirmed && installed.ModRevision <= current.ModRevision {
				return false, ErrRoutedSchedule
			}
			history, err := s.opnsenseReceiptHistory(ctx, base, installed, watermark)
			if err != nil {
				return false, ErrRoutedSchedule
			}
			guards = append(guards, history)
		}
		p.NodeFence = old.NodeFence + 1
		if old.TargetRevision == p.TargetRevision {
			if old.ReleaseWorkID != p.ReleaseWorkID || old.PlanHash != p.PlanHash || old.ArtifactDigest != p.ArtifactDigest ||
				old.InputGeneration != p.InputGeneration {
				return false, ErrRoutedSchedule
			}
			if confirmed || currentOPNsensePermit(old, head, now) {
				return confirmed, nil
			}
			p.ExpectedCurrentRevision = old.ExpectedCurrentRevision
		} else {
			if !confirmed || p.TargetRevision-old.TargetRevision != 1 {
				return false, ErrRoutedSchedule
			}
			p.ExpectedCurrentRevision = old.TargetRevision
		}
	}
	p.ExpiresAt = now.Add(90 * time.Second).UTC().Format(time.RFC3339)
	p.OperationID = "opnsense-auto-" + digestBytes([]byte(strings.Join([]string{
		p.AuthorityEpoch, key, p.ReleaseWorkID, strconv.FormatUint(p.NodeFence, 10),
	}, "\x00")))
	observability.OperationID(ctx, p.OperationID)
	err = s.issueOPNsensePlan(ctx, p, guards)
	if errors.Is(err, ErrRoutedDependency) {
		return false, nil
	}
	return false, err
}

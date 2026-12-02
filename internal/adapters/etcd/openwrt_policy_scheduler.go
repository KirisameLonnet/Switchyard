package etcd

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/observability"
)

const openWrtPolicyAutoPrefix = "openwrt-auto-"

func openWrtPolicyCurrentKey(root string, scope domain.NodeRecoveryScope) string {
	return blockPermitKey(root, scope.TenantID, scope.NodeID, scope.NamespaceID) + "-policy-current"
}

func openWrtPolicyOperationKey(root string, scope domain.NodeRecoveryScope, operation string) string {
	if strings.HasPrefix(operation, openWrtPolicyAutoPrefix) {
		return blockPermitKey(root, scope.TenantID, scope.NodeID, scope.NamespaceID) + "-policy-operations/" + component(operation)
	}
	return blockOperationKey(root, scope.TenantID, operation)
}

func decodeOpenWrtPolicyCurrent(row *mvccpb.KeyValue, head WriterHead, scope domain.NodeRecoveryScope) (domain.InitialBlockPermit, bool) {
	var p domain.InitialBlockPermit
	if !durableAuthRecord(row, 8<<10) || decode(row.Value, &p) != nil || p.Platform != domain.InitialBlockOpenWrtPolicy ||
		p.RecoveryScope() != scope || !strings.HasPrefix(p.OperationID, openWrtPolicyAutoPrefix) {
		return p, false
	}
	_, valid := blockPermitExpiry(p, head.Epoch)
	return p, valid
}

func openWrtPolicyReleaseMatches(a, b domain.InitialBlockPermit) bool {
	return a.RecoveryScope() == b.RecoveryScope() && a.LeaseID == b.LeaseID && a.Epoch == b.Epoch &&
		a.Platform == b.Platform && a.ReleaseResourceID == b.ReleaseResourceID && a.ReleaseWorkID == b.ReleaseWorkID &&
		a.TargetRevision == b.TargetRevision && a.PreviousRevision == b.PreviousRevision && a.InputGeneration == b.InputGeneration &&
		a.PlanHash == b.PlanHash && a.ArtifactDigest == b.ArtifactDigest
}

func (s *Store) reconcileOpenWrtPolicy(ctx context.Context, target routedDeploymentTarget, policy compiler.OpenWrtPolicyCapabilities) (bool, error) {
	w, head := target.work, s.writer.head
	m := policy.Model
	if w.Revision == 0 {
		return false, ErrRoutedSchedule
	}
	p := domain.InitialBlockPermit{TenantID: w.TenantID, NodeID: m.NodeID, NamespaceID: m.NamespaceID, LeaseID: m.Lease.LeaseID,
		Epoch: head.Epoch, PlanHash: w.PlanHash, ReleaseResourceID: w.ResourceID, ReleaseWorkID: w.WorkID,
		TargetRevision: w.Revision, PreviousRevision: w.Revision - 1, ArtifactDigest: w.ArtifactDigest,
		Platform: domain.InitialBlockOpenWrtPolicy, InputGeneration: target.inputGeneration}
	scope := p.RecoveryScope()
	if _, ok := head.routedSigner(scope); !ok {
		scoped, err := s.enrolledNativePolicyStore(ctx, scope, w.ResourceID, "", domain.NodeEnrollmentOpenWrt, false)
		if err != nil {
			return false, err
		}
		return scoped.reconcileOpenWrtPolicy(ctx, target, policy)
	}
	currentKey := openWrtPolicyCurrentKey(s.root, scope)
	_, watermarkKey := openWrtRoutedReceiptKeys(s.root, scope, "")
	reply, err := s.txn(ctx).Then(clientv3.OpGet(currentKey), clientv3.OpGet(watermarkKey)).Commit()
	if err != nil {
		return false, err
	}
	rows, err := transactionReads(reply.Responses, 2)
	if err != nil {
		return false, ErrRoutedSchedule
	}
	current, watermark := rows[0], rows[1]
	guards := []clientv3.Cmp{recordCondition(watermarkKey, watermark)}
	now := time.Now().UTC()
	var previousOperation string
	if current != nil {
		old, valid := decodeOpenWrtPolicyCurrent(current, head, scope)
		if !valid || old.ReleaseResourceID != p.ReleaseResourceID || old.LeaseID != p.LeaseID || old.TargetRevision > p.TargetRevision {
			return false, ErrRoutedSchedule
		}
		previousOperation = old.OperationID
		if old.TargetRevision == p.TargetRevision && !openWrtPolicyReleaseMatches(old, p) {
			return false, ErrRoutedSchedule
		}
	}
	if watermark != nil {
		var installed domain.SignedOpenWrtRoutedInstallation
		if !durableAuthRecord(watermark, maxRoutedReceipt) || decode(watermark.Value, &installed) != nil ||
			!validOpenWrtRoutedReceipt(installed, head, scope) {
			return false, ErrRoutedSchedule
		}
		old := installed.Installation.Permit
		if old.Platform != domain.InitialBlockOpenWrtPolicy || old.ReleaseResourceID != p.ReleaseResourceID || old.LeaseID != p.LeaseID ||
			old.TargetRevision > p.TargetRevision {
			return false, ErrRoutedSchedule
		}
		if old.TargetRevision == p.TargetRevision {
			if !openWrtPolicyReleaseMatches(old, p) || current != nil && old.OperationID != previousOperation {
				return false, ErrRoutedSchedule
			}
			history, _ := openWrtRoutedReceiptKeys(s.root, scope, old.OperationID)
			proof, err := s.txn(ctx).If(recordCondition(watermarkKey, watermark), recordCondition(currentKey, current)).Then(clientv3.OpGet(history)).Commit()
			if err != nil || !proof.Succeeded {
				return false, ErrRoutedSchedule
			}
			records, err := transactionReads(proof.Responses, 1)
			if err != nil || !sameDurableAssignment(watermark, records[0]) {
				return false, ErrRoutedSchedule
			}
			return true, nil
		}
		if old.TargetRevision != p.PreviousRevision {
			return false, ErrRoutedSchedule
		}
	} else if p.PreviousRevision != 0 {
		return false, ErrRoutedSchedule
	}
	if current != nil {
		old, _ := decodeOpenWrtPolicyCurrent(current, head, scope)
		if old.TargetRevision == p.TargetRevision && validBlockPermit(old, head.Epoch, now) {
			return false, nil
		}
	}
	p.ExpiresAt = now.Add(90 * time.Second).Format(time.RFC3339)
	seed, err := json.Marshal([]string{head.Epoch, currentKey, w.WorkID, previousOperation, p.ExpiresAt})
	if err != nil {
		return false, err
	}
	p.OperationID = openWrtPolicyAutoPrefix + digestBytes(seed)
	observability.OperationID(ctx, p.OperationID)
	return false, s.issueInitialBlockPermit(ctx, p, current, guards)
}

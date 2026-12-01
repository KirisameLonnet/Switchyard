package etcd

import (
	"context"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/observability"
)

// ReconcileRoleBindingResource resumes from durable assignments/receipts.
// It never treats a committed intent revision as a native acknowledgement.
func (s *Store) ReconcileRoleBindingResource(ctx context.Context, scope RoutedResourceScope) (RoutedScheduleObservation, error) {
	var result RoutedScheduleObservation
	if s == nil || s.writer == nil || ctx == nil || !scope.Valid() || !domain.IsRoleBindingResourceID(scope.ResourceID) {
		return result, domain.ErrRoleBindingInstallation
	}
	target, at, err := s.readRoutedDeploymentTarget(ctx, scope)
	result.StoreRevision = at
	if err != nil {
		return result, err
	}
	if target.work.WorkID == "" {
		return result, nil
	}
	result.Unfinished = 1
	if target.binding == nil {
		result.Blocked = 1
		return result, domain.ErrRoleBindingInstallation
	}
	work, plan, head := target.work, *target.binding, s.writer.head
	native := plan.NativePlans[0].Program
	p := domain.RoleBindingPlanPermit{SchemaVersion: domain.RoleBindingPermitVersion, TenantID: scope.TenantID, NodeID: native.NodeID, NamespaceID: native.NetworkNamespaceID, ResourceID: scope.ResourceID,
		WorkID: work.WorkID, TargetRevision: work.Revision, InputGeneration: target.inputGeneration, PlanHash: work.PlanHash, ArtifactDigest: work.ArtifactDigest,
		AuthorityEpoch: head.Epoch, AuthorityGeneration: head.Generation, NodeFence: 1}
	current, err := s.CurrentRoleBinding(ctx, p.RecoveryScope(), p.ResourceID)
	if err != nil && !errors.Is(err, domain.ErrRoleBindingNotIssued) {
		result.Blocked = 1
		return result, err
	}
	if err == nil {
		old := current.Permit
		if old.TargetRevision > p.TargetRevision || old.NodeFence == math.MaxUint64 {
			result.Blocked = 1
			return result, domain.ErrRoleBindingInstallation
		}
		if old.TargetRevision == p.TargetRevision {
			p.ExpectedCurrentRevision, p.PreviousReceiptSHA256 = old.ExpectedCurrentRevision, old.PreviousReceiptSHA256
			// The target comparison also checks validity, so supply a bounded
			// deadline and operation before comparing the candidate identity.
			p.ExpiresAt, p.OperationID = old.ExpiresAt, old.OperationID
			if !old.MatchesTarget(p) {
				result.Blocked = 1
				return result, domain.ErrRoleBindingInstallation
			}
			if current.Recorded {
				result.Unfinished = 0
				return result, nil
			}
			if currentBindingPermit(old, head) {
				return result, nil
			}
		} else {
			if !current.Recorded {
				result.Blocked = 1
				return result, domain.ErrRoleBindingInstallation
			}
			_, _, _, watermark := bindingInstallationKeys(s.root, old)
			reply, err := s.txn(ctx).Then(routedDependencyReads([]string{watermark})...).Commit()
			if err != nil {
				return result, err
			}
			rows, err := transactionReads(reply.Responses, 1)
			if err != nil {
				return result, err
			}
			proof, ok := verifiedBindingReceipt(rows[0], head, old)
			if !ok || proof.Installation.ObservedDigest != native.ExpectedBaseDigest {
				result.Blocked = 1
				return result, domain.ErrRoleBindingInstallation
			}
			p.ExpectedCurrentRevision, p.PreviousReceiptSHA256 = old.TargetRevision, digestBytes(rows[0].Value)
		}
		p.NodeFence = old.NodeFence + 1
	}
	key, _, _, _ := bindingInstallationKeys(s.root, p)
	p.ExpiresAt = time.Now().Add(90 * time.Second).UTC().Truncate(time.Second).Format(time.RFC3339)
	p.OperationID = "binding-auto-" + digestBytes([]byte(strings.Join([]string{p.AuthorityEpoch, key, p.WorkID, strconv.FormatUint(p.NodeFence, 10)}, "\x00")))
	observability.OperationID(ctx, p.OperationID)
	if err := s.IssueRoleBindingPlan(ctx, p); err != nil {
		result.Blocked = 1
		return result, err
	}
	return result, nil
}

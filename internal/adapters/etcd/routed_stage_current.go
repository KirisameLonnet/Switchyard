package etcd

import (
	"context"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// CurrentRouteStage discovers the active scope's current operation and
// immutable result. Nodes still claim the operation before native execution.
func (s *Store) CurrentRouteStage(ctx context.Context, scope domain.NodeRecoveryScope, stage domain.NativeStage) (domain.RouteStageCurrent, error) {
	var empty domain.RouteStageCurrent
	if s == nil || s.writer == nil || ctx == nil || !stage.IsRouteStage() {
		return empty, domain.ErrRouteStagePermit
	}
	head := s.writer.head
	if _, allowed := head.routedSigner(scope); !allowed {
		return empty, domain.ErrRouteStagePermit
	}
	assignmentKey := routeStageAssignmentKey(s.root, scope)
	view, err := s.txn(ctx).If(pfScopeNotRetired(s.root, scope)).Then(clientv3.OpGet(assignmentKey)).Commit()
	if err != nil {
		return empty, err
	}
	if !view.Succeeded {
		return empty, domain.ErrPFContinuationScopeRetired
	}
	rows, err := transactionReads(view.Responses, 1)
	if err != nil {
		return empty, domain.ErrRouteStagePermit
	}
	if rows[0] == nil {
		return empty, domain.ErrRouteStageNotIssued
	}
	assigned, err := s.readStagedRouteAssignment(rows[0], scope)
	if err != nil {
		return empty, err
	}
	assignment := assigned.Assignment
	base, err := s.pinRouteStageAssignment(ctx, assignment)
	if err != nil {
		return empty, err
	}
	r := assignment.Release
	publication, err := s.pinRoutedRelease(ctx, stagedReleaseKeys(s.root, scope.TenantID, r), r.Revision, r.InputGeneration,
		scope.TenantID, r.ResourceID, r.WorkID, r.PlanHash, r.ArtifactDigest)
	if err != nil {
		return empty, err
	}
	_, operation, err := compiler.VerifyAssignedStagedRouteOperation(base.record.Projection, assignment, stage)
	if err != nil {
		return empty, domain.ErrRouteStagePermit
	}
	target := operation.Local.Identity(scope.TenantID)
	key := routeStagePermitKey(s.root, target)
	conditions := append(base.conditions, publication.conditions...)
	view, err = s.txn(ctx).If(conditions...).Then(clientv3.OpGet(key)).Commit()
	if err != nil || !view.Succeeded {
		return empty, domain.ErrRouteStagePermit
	}
	rows, err = transactionReads(view.Responses, 1)
	if err != nil {
		return empty, domain.ErrRouteStagePermit
	}
	current := rows[0]
	if current == nil {
		return empty, domain.ErrRouteStageNotIssued
	}
	issued, valid := s.readPreviousRouteStage(ctx, assignment, current)
	permit := issued.Permit
	if valid && permit.Assignment != assignment {
		return empty, domain.ErrRouteStageNotIssued
	}
	if !valid || permit.Assignment != assignment || permit.Target != target || issued.ReleaseRevision != publication.releaseRevision ||
		issued.InputFence != publication.inputFence {
		return empty, domain.ErrRouteStagePermit
	}
	history := routeStageOperationKey(s.root, scope, permit.OperationID)
	receipt := routeStageReceiptKey(s.root, scope, permit.OperationID)
	view, err = s.txn(ctx).If(append(conditions, recordCondition(key, current))...).Then(clientv3.OpGet(history), clientv3.OpGet(receipt)).Commit()
	if err != nil || !view.Succeeded {
		return empty, domain.ErrRouteStagePermit
	}
	rows, err = transactionReads(view.Responses, 2)
	if err != nil || !sameDurableAssignment(current, rows[0]) {
		return empty, domain.ErrRouteStagePermit
	}
	present := rows[1] != nil
	if present {
		proof, valid := readSignedRouteStage(rows[1], head)
		if !valid || !proof.Receipt.Permit.Equal(permit) || !immutableKV(rows[1]) || rows[1].ModRevision <= rows[0].ModRevision {
			return empty, domain.ErrRouteStageReceipt
		}
	} else if !permit.ValidAt(time.Now()) {
		if stage == domain.ActivateIngress && assignment.PFContinuation != (domain.PFRouteContinuation{}) {
			rollback, err := s.pinPFContinuationRollback(ctx, scope)
			if err == nil && rollback.head == assignment {
				state := rollback.observation
				return domain.RouteStageCurrent{Permit: state.proof.Receipt.Permit, Recorded: true}, nil
			}
		}
		return empty, domain.ErrRouteStageNotIssued
	}
	return domain.RouteStageCurrent{Permit: permit, Recorded: present}, nil
}

package etcd

import (
	"context"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// WaitRouteStagePermit is a hint for discovery. It never returns a permit or
// changes stage state. The bounded lease is shared across controller replicas.
func (s *Store) WaitRouteStagePermit(ctx context.Context, scope domain.NodeRecoveryScope, seen [2]string) error {
	if s == nil || s.writer == nil {
		return domain.ErrRouteStagePermit
	}
	if _, authorized := s.writer.head.routedSigner(scope); !authorized {
		return domain.ErrNodeEnrollmentDenied
	}
	lease, err := s.client.Grant(ctx, 8)
	if err != nil {
		return err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 200*time.Millisecond)
		defer cancel()
		_, _ = s.client.Revoke(cleanup, lease.ID)
	}()
	waiter := s.root + "/runtime/route-stage-waiters/" + component(scope.TenantID) + "/" + component(scope.NodeID)
	reserve, err := s.txn(ctx).If(clientv3.Compare(clientv3.Version(waiter), "=", 0)).
		Then(clientv3.OpPut(waiter, "", clientv3.WithLease(lease.ID))).Commit()
	if err != nil {
		return err
	}
	if !reserve.Succeeded {
		return domain.ErrRouteStageWaitInUse
	}
	return s.waitAssignedRoutePermits(ctx, scope, seen)
}

func (s *Store) waitAssignedRoutePermits(ctx context.Context, scope domain.NodeRecoveryScope, seen [2]string) error {
	assignmentKey := routeStageAssignmentKey(s.root, scope)
	view, err := s.txn(ctx).Then(clientv3.OpGet(assignmentKey)).Commit()
	if err != nil {
		return err
	}
	rows, err := transactionReads(view.Responses, 1)
	if err != nil {
		return err
	}
	watches := []routeStageWakeKey{{key: assignmentKey, after: view.Header.Revision}}
	if rows[0] == nil {
		return s.waitRouteStageKeys(ctx, watches)
	}
	assigned, err := s.readStagedRouteAssignment(rows[0], scope)
	if err != nil {
		return err
	}
	assignment := assigned.Assignment
	stages := [2]domain.NativeStage{domain.ProtectIngress, domain.ActivateIngress}
	var targets [2]domain.RouteStageIdentity
	var keys [2]string
	var reads [2]clientv3.Op
	for i, stage := range stages {
		_, operation, err := compiler.VerifyStagedRouteNodeArtifact(assigned.Projection, scope.TenantID,
			stageProjectionScope(scope, assignment.Platform), stage, assignment.Release.PlanHash)
		if err != nil {
			return err
		}
		targets[i] = operation.Local.Identity(scope.TenantID)
		keys[i] = routeStagePermitKey(s.root, targets[i])
		reads[i] = clientv3.OpGet(keys[i])
	}
	permits, err := s.txn(ctx).If(recordCondition(assignmentKey, rows[0])).Then(reads[:]...).Commit()
	if err != nil {
		return err
	}
	if !permits.Succeeded {
		return nil // The assignment changed after the first read.
	}
	rows, err = transactionReads(permits.Responses, len(keys))
	if err != nil {
		return err
	}
	for i, key := range keys {
		record, valid := readRouteStageRecord(rows[i], s.writer.head)
		p := record.Permit
		if valid && p.Assignment == assignment && p.Target == targets[i] && p.OperationID != seen[i] && p.ValidAt(time.Now()) {
			return nil
		}
		watches = append(watches, routeStageWakeKey{key: key, after: permits.Header.Revision, putOnly: true})
	}
	return s.waitRouteStageKeys(ctx, watches)
}

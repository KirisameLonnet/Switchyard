package etcd

import (
	"context"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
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
	reserve, err := s.txn(ctx).If(clientv3.Compare(clientv3.Version(waiter), "=", 0), pfScopeNotRetired(s.root, scope)).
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
	assignmentWatch := routeStageWakeKey{key: assignmentKey, after: view.Header.Revision}
	if rows[0] == nil {
		return s.waitRouteStageKeys(ctx, []routeStageWakeKey{assignmentWatch})
	}
	assigned, err := s.readStagedRouteAssignment(rows[0], scope)
	if err != nil {
		return err
	}
	return s.waitVerifiedRouteStagePermits(ctx, assignmentWatch, rows[0], assigned.Assignment, seen,
		func(stage domain.NativeStage) (domain.RouteStageIdentity, error) {
			_, operation, err := compiler.VerifyAssignedStagedRouteOperation(assigned.Projection, assigned.Assignment, stage)
			return operation.Local.Identity(scope.TenantID), err
		})
}

func (s *Store) waitVerifiedRouteStagePermits(ctx context.Context, assignmentWatch routeStageWakeKey,
	assignmentRow *mvccpb.KeyValue, assignment domain.RouteStageAssignment, seen [2]string,
	verify func(domain.NativeStage) (domain.RouteStageIdentity, error),
) error {
	type stageWatch struct {
		target domain.RouteStageIdentity
		key    string
		seen   string
	}
	var verified []stageWatch
	var reads []clientv3.Op
	var firstErr error
	for i, stage := range [...]domain.NativeStage{domain.ProtectIngress, domain.ActivateIngress} {
		target, err := verify(stage)
		if err != nil {
			// An unverified stage has no watchable key. Other stages
			// can still provide a discovery hint for the same assignment.
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		key := routeStagePermitKey(s.root, target)
		verified = append(verified, stageWatch{target: target, key: key, seen: seen[i]})
		reads = append(reads, clientv3.OpGet(key))
	}
	if len(verified) == 0 {
		return firstErr
	}
	permits, err := s.txn(ctx).If(recordCondition(assignmentWatch.key, assignmentRow)).Then(reads...).Commit()
	if err != nil {
		return err
	}
	if !permits.Succeeded {
		return nil // The assignment changed after the first read.
	}
	rows, err := transactionReads(permits.Responses, len(verified))
	if err != nil {
		return err
	}
	watches := []routeStageWakeKey{assignmentWatch}
	for i, stage := range verified {
		record, valid := readRouteStageRecord(rows[i], s.writer.head)
		p := record.Permit
		if valid && p.Assignment == assignment && p.Target == stage.target && p.OperationID != stage.seen && p.ValidAt(time.Now()) {
			return nil
		}
		watches = append(watches, routeStageWakeKey{key: stage.key, after: permits.Header.Revision, putOnly: true})
	}
	return s.waitRouteStageKeys(ctx, watches)
}

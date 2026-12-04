package etcd

import (
	"context"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

// Immutable operation history locates a generation even after its current
// head has advanced. Looking it up grants no execution or readiness authority.
func (s *Store) readRouteStageOperation(ctx context.Context, target domain.RouteStageIdentity, operationID string) (routeStageRecord, error) {
	var empty routeStageRecord
	if s == nil || s.writer == nil || ctx == nil || !target.Valid() || !sandboxNodeID(operationID) {
		return empty, domain.ErrRouteStagePermit
	}
	key := routeStageOperationKey(s.root, target.Scope, operationID)
	view, err := s.txn(ctx).Then(clientv3.OpGet(key)).Commit()
	if err != nil {
		return empty, err
	}
	rows, err := transactionReads(view.Responses, 1)
	if err != nil || !immutableKV(rows[0]) {
		return empty, domain.ErrRouteStagePermit
	}
	record, valid := readRouteStageRecord(rows[0], s.writer.head)
	if !valid || record.Permit.Target != target || record.Permit.OperationID != operationID {
		return empty, domain.ErrRouteStagePermit
	}
	return record, nil
}

// Current permit heads keep monotonically increasing attempt fences across
// assignments. Immutable operations and per-assignment readiness stay intact.
func newerRouteStageAssignment(next domain.RouteStageAssignment, target domain.RouteStageIdentity, old domain.RouteStagePermit) bool {
	prior := old.Assignment
	forward := next.Release.Revision > prior.Release.Revision
	continuation := next.PFContinuation != (domain.PFRouteContinuation{}) && next.Release == prior.Release &&
		next.PFContinuation.InputGeneration > prior.DeploymentInputGeneration()
	return next.Valid() && next.PredecessorDigest != "" && old.Valid() &&
		next.Fence > prior.Fence && next.Scope == prior.Scope && next.Platform == prior.Platform &&
		next.AuthorityID == prior.AuthorityID && next.Epoch == prior.Epoch && next.AuthorityGeneration == prior.AuthorityGeneration &&
		next.Release.ResourceID == prior.Release.ResourceID && (forward || continuation) &&
		target.Scope == old.Target.Scope && target.Platform == old.Target.Platform && target.Stage == old.Target.Stage && target.StepID == old.Target.StepID
}

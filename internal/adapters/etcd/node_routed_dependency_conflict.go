package etcd

import (
	"context"
	"reflect"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// ReadDependencyConflict proves an explicit conflict for a dependency in
// the exact currently assigned release. A read error, missing ready key,
// normal deployment transition or unknown authority is not that evidence.
func (f *RoutedNodeFeed) ReadDependencyConflict(ctx context.Context, permit domain.RoutedPlanPermit) (string, error) {
	if ctx == nil || permit.RecoveryScope() != f.scope {
		return "", ErrRoutedPermit
	}
	s := f.store
	head := s.writer.head
	if _, valid := routedPermitExpiry(permit); !valid || head.Epoch != permit.AuthorityEpoch || head.Generation != permit.AuthorityGeneration {
		return "", ErrRoutedPermit
	}
	current, operation := routedAssignmentKeys(s.root, permit)
	assigned, err := s.txn(ctx).Then(clientv3.OpGet(current), clientv3.OpGet(operation)).Commit()
	if err != nil {
		return "", err
	}
	rows, err := transactionReads(assigned.Responses, 2)
	if err != nil || !sameDurableAssignment(rows[0], rows[1]) {
		return "", ErrRoutedPermit
	}
	assignment, valid := decodeRoutedRecord(rows[1], permit.TenantID, permit.NodeID, permit.NamespaceID)
	if !valid || !reflect.DeepEqual(permit, assignment.Permit) ||
		compiler.VerifyLinuxHostNodeArtifact(assignment.Artifact, permit.TenantID, permit.NodeID, permit.NamespaceID, permit.PlanHash) != nil {
		return "", ErrRoutedPermit
	}
	if len(assignment.Dependencies) == 0 {
		return "", nil
	}
	release := publishedRoutedKeys(s.root, permit).current
	ops := []clientv3.Op{clientv3.OpGet(release)}
	for _, dep := range assignment.Dependencies {
		scope := domain.NodeRecoveryScope{TenantID: permit.TenantID, NodeID: dep.Scope.NodeID, NamespaceID: dep.Scope.NamespaceID}
		ops = append(ops, clientv3.OpGet(routedReadyKey(s.root, scope.TenantID, scope.NodeID, scope.NamespaceID)),
			clientv3.OpGet(routedConflictKey(s.root, scope)))
	}
	proof, err := s.txn(ctx).If(recordCondition(current, rows[0]), recordCondition(operation, rows[1]),
		clientv3.Compare(clientv3.ModRevision(release), "=", assignment.ReleaseRevision),
		clientv3.Compare(clientv3.LeaseValue(release), "=", 0)).Then(ops...).Commit()
	if err != nil {
		return "", err
	}
	if !proof.Succeeded {
		return "", ErrRoutedPermit
	}
	state, err := transactionReads(proof.Responses, len(ops))
	if err != nil || !durableAuthRecord(state[0], 8<<10) {
		return "", ErrRoutedPermit
	}
	active, err := readCurrent(state[0])
	if err != nil || active.WorkID != permit.ReleaseWorkID || active.Revision != permit.TargetRevision {
		return "", ErrRoutedPermit
	}
	for i, dep := range assignment.Dependencies {
		ready, conflict := state[i*2+1], state[i*2+2]
		if conflict == nil {
			continue
		}
		scope := domain.NodeRecoveryScope{TenantID: permit.TenantID, NodeID: dep.Scope.NodeID, NamespaceID: dep.Scope.NamespaceID}
		signer, found := head.routedSigner(scope)
		var signed domain.SignedRoutedConflict
		if ready != nil || !found || !durableAuthRecord(conflict, maxRoutedReceipt) || decode(conflict.Value, &signed) != nil ||
			signed.Verify(head.AuthorityID, signer) != nil {
			return "", ErrRoutedDependency
		}
		p := signed.Observation.Permit
		if p.AuthorityEpoch != head.Epoch || p.AuthorityGeneration != head.Generation || p.ReleaseResourceID != permit.ReleaseResourceID {
			return "", ErrRoutedDependency
		}
		if p.ReleaseWorkID == permit.ReleaseWorkID && p.TargetRevision == permit.TargetRevision && p.PlanHash == permit.PlanHash &&
			p.ArtifactDigest == permit.ArtifactDigest && p.InputGeneration == permit.InputGeneration && conflict.ModRevision > dep.Revision {
			return digestBytes(conflict.Value), nil
		}
	}
	return "", nil
}

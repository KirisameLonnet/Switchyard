package etcd

import (
	"context"
	"errors"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func (s *Store) lookupRoleBindingWork(ctx context.Context, request controller.AtomicWorkRead, keys commitKeys, authScope controller.AtomicCommit,
	work workRecord, publication *mvccpb.KeyValue, raw []byte,
) (*domain.RoleBindingWorkStatus, error) {
	conditions := append(s.authConditions(keys, request.AuthorizationFence), recordCondition(releaseKey(keys), publication))
	unknown := func() (*domain.RoleBindingWorkStatus, error) {
		_, err := s.readRoutedWorkState(ctx, keys, authScope, conditions, []clientv3.Op{clientv3.OpGet(keys.current)})
		if err != nil {
			return nil, err
		}
		return &domain.RoleBindingWorkStatus{Phase: domain.RoleBindingWorkUnknown, NativeHealth: domain.RoleBindingHealthUnknown}, nil
	}
	plan, err := compiler.VerifyRoleBindingRelease(raw, work.TenantID, work.ResourceID, work.PlanHash)
	if err != nil || plan.IR.Revision != work.Revision || s.writer == nil {
		return unknown()
	}
	scope := plan.IR.Assignment.Interface.Scope.NodeRecoveryScope
	p := domain.RoleBindingPlanPermit{TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, ResourceID: work.ResourceID}
	currentKey, _, _, confirmedKey := bindingInstallationKeys(s.root, p)
	names := []string{keys.current, currentKey, confirmedKey}
	rows, err := s.readRoutedWorkState(ctx, keys, authScope, conditions, routedDependencyReads(names))
	if err != nil {
		return nil, err
	}
	for i, key := range names {
		conditions = append(conditions, recordCondition(key, rows[i]))
	}
	if !durableAuthRecord(rows[0], 8<<10) {
		return unknown()
	}
	desired, err := readCurrent(rows[0])
	if err != nil || desired.Revision < work.Revision || desired.Revision == work.Revision && (desired.WorkID != work.WorkID || rows[0].ModRevision != publication.CreateRevision) {
		return unknown()
	}
	// Prove the newer desired pointer as well; a bare revision number is not
	// enough to assert that a historical work has actually been superseded.
	desiredKeys := keysFor(s.root, controller.AtomicCommit{TenantID: work.TenantID, ResourceID: work.ResourceID}, desired.Revision, desired.WorkID)
	desiredNames := historyKeys(desiredKeys)
	history, err := s.readRoutedWorkState(ctx, keys, authScope, conditions, routedDependencyReads(desiredNames))
	if err != nil {
		return nil, err
	}
	if verifyHistory(history, work.TenantID, work.ResourceID, desired.Revision, desired.WorkID, desired.Digest, "") != nil || history[1].CreateRevision != rows[0].ModRevision {
		return unknown()
	}
	for i, key := range desiredNames {
		conditions = append(conditions, recordCondition(key, history[i]))
	}
	result := &domain.RoleBindingWorkStatus{Phase: domain.RoleBindingWorkAwaiting, DesiredRevision: desired.Revision, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, NativeHealth: domain.RoleBindingHealthUnobserved}
	if desired.Revision > work.Revision {
		result.Phase = domain.RoleBindingWorkSuperseded
	}
	current, err := s.CurrentRoleBinding(ctx, scope, work.ResourceID)
	if err != nil {
		if !errors.Is(err, domain.ErrRoleBindingNotIssued) || rows[1] != nil || rows[2] != nil {
			return unknown()
		}
		conditions = append(conditions, clientv3.Compare(clientv3.Version(bindingOperationPrefix(s.root, p)), "=", 0).WithPrefix())
	} else {
		assigned, ok := decodeBindingAssignment(rows[1])
		if !ok || assigned.Permit != current.Permit || current.Permit.TargetRevision > desired.Revision {
			return unknown()
		}
		p = current.Permit
		_, assignedOperation, _, _ := bindingInstallationKeys(s.root, p)
		assignedHistory, err := s.readRoutedWorkState(ctx, keys, authScope, conditions, []clientv3.Op{clientv3.OpGet(assignedOperation)})
		if err != nil {
			return nil, err
		}
		if !sameDurableAssignment(rows[1], assignedHistory[0]) {
			return unknown()
		}
		conditions = append(conditions, recordCondition(assignedOperation, assignedHistory[0]))
		if p.TargetRevision == work.Revision && (p.WorkID != work.WorkID || p.PlanHash != work.PlanHash || p.ArtifactDigest != work.ArtifactDigest) {
			return unknown()
		}
		result.AssignedRevision = p.TargetRevision
		if rows[2] != nil {
			var proof domain.SignedRoleBindingInstallation
			if decode(rows[2].Value, &proof) != nil {
				return unknown()
			}
			installed := proof.Installation.Permit
			if installed.ResourceID != work.ResourceID || installed.RecoveryScope() != scope || installed.TargetRevision > p.TargetRevision || installed.TargetRevision == work.Revision && (installed.WorkID != work.WorkID || installed.PlanHash != work.PlanHash || installed.ArtifactDigest != work.ArtifactDigest) {
				return unknown()
			}
			pins, err := s.pinBindingMeasurement(ctx, proof)
			if err != nil || pins.confirmed.ModRevision != rows[2].ModRevision {
				return unknown()
			}
			conditions = append(conditions, pins.conditions...)
			result.ConfirmedRevision = installed.TargetRevision
			result.ObservedDigest = proof.Installation.ObservedDigest
			result.ReceiptDigest = proof.Digest()
			if work.Revision == desired.Revision && installed.TargetRevision == work.Revision {
				result.Phase = domain.RoleBindingWorkConfirmed
			}
			sampleKey := bindingObservationKey(s.root, installed)
			latest, err := s.readRoutedWorkState(ctx, keys, authScope, conditions, []clientv3.Op{clientv3.OpGet(sampleKey), clientv3.OpGet(sampleKey + "/first")})
			if err != nil {
				return nil, err
			}
			conditions = append(conditions, recordCondition(sampleKey, latest[0]))
			conditions = append(conditions, recordCondition(sampleKey+"/first", latest[1]))
			if latest[0] != nil {
				if !durableAuthRecord(latest[1], 128) || !immutableKV(latest[1]) || !validDigest(string(latest[1].Value)) || latest[1].CreateRevision != latest[0].CreateRevision {
					return unknown()
				}
				sample, err := readBindingObservation(latest[0], proof, s.writer.head)
				if err != nil || latest[0].CreateRevision <= rows[2].ModRevision {
					return unknown()
				}
				sampleHistory := sampleKey + "/history/" + digestBytes(latest[0].Value)
				known, err := s.readRoutedWorkState(ctx, keys, authScope, conditions, []clientv3.Op{clientv3.OpGet(sampleHistory)})
				if err != nil {
					return nil, err
				}
				if !sameDurableAssignment(latest[0], known[0]) {
					return unknown()
				}
				conditions = append(conditions, recordCondition(sampleHistory, known[0]))
				o := sample.Observation
				result.NativeObservedAt, result.NativeDigest = o.ObservedAt, o.NativeDigest
				switch o.State {
				case domain.RoleBindingNativeMatched:
					result.NativeHealth = domain.RoleBindingHealthStale
					if bindingObservationFresh(o, time.Now()) {
						result.NativeHealth = domain.RoleBindingHealthFresh
					}
				case domain.RoleBindingNativeConflicted:
					result.NativeHealth = domain.RoleBindingHealthConflicted
				default:
					result.NativeHealth = domain.RoleBindingHealthUnknown
				}
			} else {
				if latest[1] != nil {
					return unknown()
				}
				conditions = append(conditions, clientv3.Compare(clientv3.Version(sampleKey+"/history/"), "=", 0).WithPrefix())
			}
		}
	}
	if _, err := s.readRoutedWorkState(ctx, keys, authScope, conditions, []clientv3.Op{clientv3.OpGet(keys.current)}); err != nil {
		return nil, err
	}
	return result, nil
}

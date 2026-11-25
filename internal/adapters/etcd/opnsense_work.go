package etcd

import (
	"context"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func (s *Store) lookupOPNsenseWork(ctx context.Context, request controller.AtomicWorkRead, keys commitKeys, authScope controller.AtomicCommit,
	work workRecord, publication *mvccpb.KeyValue, artifact []byte,
) (*domain.RoutedWorkStatus, error) {
	unknown := &domain.RoutedWorkStatus{Phase: domain.RoutedInstallUnknown}
	scopes, err := compiler.OPNsenseRouteReleaseScopes(artifact, work.TenantID, work.PlanHash)
	if err != nil || s.writer == nil || len(scopes) == 0 || len(scopes) > maxRecoveryScopes {
		return unknown, nil
	}
	conditions := append(s.authConditions(keys, request.AuthorizationFence), recordCondition(releaseKey(keys), publication))
	ops := []clientv3.Op{clientv3.OpGet(keys.current)}
	watermarks := make([]string, len(scopes))
	for i, scope := range scopes {
		_, watermarks[i] = opnsenseReceiptKeys(s.root, scope, "")
		ops = append(ops, clientv3.OpGet(watermarks[i]))
	}
	rows, err := s.readRoutedWorkState(ctx, keys, authScope, conditions, ops)
	if err != nil {
		return nil, err
	}
	if !durableAuthRecord(rows[0], 8<<10) {
		return unknown, nil
	}
	current, err := readCurrent(rows[0])
	if err != nil || current.Revision < work.Revision ||
		current.Revision == work.Revision && (current.WorkID != work.WorkID || rows[0].ModRevision != publication.CreateRevision) {
		return unknown, nil
	}
	result := &domain.RoutedWorkStatus{DesiredRevision: current.Revision, Nodes: make([]domain.RoutedNodeStatus, len(scopes))}
	conditions = append(conditions, recordCondition(keys.current, rows[0]))
	historyReads := make([]clientv3.Op, 0, len(scopes))
	signedScopes := make([]int, 0, len(scopes))
	for i, scope := range scopes {
		node := domain.RoutedNodeStatus{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, Phase: domain.RoutedInstallAwaiting}
		row := rows[i+1]
		if row != nil {
			node.Phase = domain.RoutedInstallUnknown
			proof, valid := decodeOPNsenseReceipt(row, s.writer.head, scope)
			p := proof.Installation.Permit
			if valid && p.ReleaseResourceID == work.ResourceID && p.TargetRevision <= current.Revision &&
				(p.TargetRevision != work.Revision || p.ReleaseWorkID == work.WorkID && p.PlanHash == work.PlanHash && p.ArtifactDigest == work.ArtifactDigest) {
				node.ConfirmedRevision = p.TargetRevision
				node.ObservedDigest = digestBytes([]byte("switchyard.opnsense-readback.v1\x00" +
					proof.Installation.RulesDigest + proof.Installation.ManagementDigest))
				switch {
				case p.TargetRevision == work.Revision:
					node.Phase = domain.RoutedInstallConfirmed
				case p.TargetRevision > work.Revision:
					node.Phase = domain.RoutedInstallSuperseded
				default:
					node.Phase = domain.RoutedInstallAwaiting
				}
				history, _ := opnsenseReceiptKeys(s.root, scope, p.OperationID)
				historyReads = append(historyReads, clientv3.OpGet(history))
				signedScopes = append(signedScopes, i)
			}
		}
		result.Nodes[i] = node
		conditions = append(conditions, recordCondition(watermarks[i], row))
	}
	if len(historyReads) != 0 {
		history, err := s.readRoutedWorkState(ctx, keys, authScope, conditions, historyReads)
		if err != nil {
			return nil, err
		}
		for offset, index := range signedScopes {
			if !sameDurableAssignment(rows[index+1], history[offset]) {
				node := &result.Nodes[index]
				node.Phase, node.ConfirmedRevision, node.ObservedDigest = domain.RoutedInstallUnknown, 0, ""
			}
		}
	}
	result.Phase = routedOverallPhase(result, work.Revision)
	return result, nil
}

package etcd

import (
	"context"
	"encoding/json"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func (s *Store) lookupRoutedWork(ctx context.Context, request controller.AtomicWorkRead, keys commitKeys, authScope controller.AtomicCommit,
	work workRecord, publicationKV *mvccpb.KeyValue,
) (*domain.RoutedWorkStatus, error) {
	if publicationKV == nil {
		return nil, nil
	}
	publication, valid := readPublication(publicationKV, work.TenantID, work.ResourceID, work.WorkID, work.Revision, work.PlanHash, work.ArtifactDigest)
	if !valid {
		return nil, controller.ErrOutcomeUnknown
	}
	var format struct {
		SchemaVersion string `json:"schemaVersion"`
	}
	if json.Unmarshal(publication.Artifact, &format) != nil || format.SchemaVersion != compiler.LinuxHostPlanSchema {
		return nil, nil
	}
	unknown := &domain.RoutedWorkStatus{Phase: domain.RoutedInstallUnknown}
	scopes, err := compiler.LinuxHostReleaseScopes(publication.Artifact, work.TenantID, work.PlanHash)
	if err != nil || s.writer == nil || len(scopes) == 0 || len(scopes) > maxRecoveryScopes {
		return unknown, nil
	}

	conditions := append(s.authConditions(keys, request.AuthorizationFence), recordCondition(releaseKey(keys), publicationKV))
	ops := []clientv3.Op{clientv3.OpGet(keys.current)}
	watermarks := make([]string, len(scopes))
	for i, scope := range scopes {
		_, watermarks[i] = routedReceiptKeys(s.root, domain.RoutedPlanPermit{TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID})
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
		current.Revision == work.Revision && (current.WorkID != work.WorkID || rows[0].ModRevision != publicationKV.CreateRevision) {
		return unknown, nil
	}
	result := &domain.RoutedWorkStatus{Phase: domain.RoutedInstallAwaiting, DesiredRevision: current.Revision,
		Nodes: make([]domain.RoutedNodeStatus, len(scopes))}
	conditions = append(conditions, recordCondition(keys.current, rows[0]))
	var confirm []clientv3.Op
	var candidateIndices []int
	for i, scope := range scopes {
		node := domain.RoutedNodeStatus{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, Phase: domain.RoutedInstallAwaiting}
		watermark := rows[i+1]
		if watermark != nil {
			proof, valid := s.routedWorkReadback(work, current.Revision, scope, watermark)
			node.Phase = domain.RoutedInstallUnknown
			if valid {
				p := proof.Installation.Permit
				node.ConfirmedRevision = p.TargetRevision
				node.ObservedDigest = digestBytes([]byte("switchyard.routed-readback.v1\x00" +
					proof.Installation.GuardDigest + proof.Installation.ClassifierDigest + proof.Installation.RouteDigest))
				switch {
				case p.TargetRevision == work.Revision:
					node.Phase = domain.RoutedInstallConfirmed
				case p.TargetRevision > work.Revision:
					node.Phase = domain.RoutedInstallSuperseded
				default:
					node.Phase = domain.RoutedInstallAwaiting
				}
				receipt, _ := routedReceiptKeys(s.root, p)
				confirm = append(confirm, clientv3.OpGet(receipt))
				candidateIndices = append(candidateIndices, i)
			}
		}
		result.Nodes[i] = node
		conditions = append(conditions, recordCondition(watermarks[i], watermark))
	}
	if len(confirm) != 0 {
		receiptRows, err := s.readRoutedWorkState(ctx, keys, authScope, conditions, confirm)
		if err != nil {
			return nil, err
		}
		for i, index := range candidateIndices {
			if !sameDurableAssignment(rows[index+1], receiptRows[i]) {
				node := &result.Nodes[index]
				node.Phase, node.ConfirmedRevision, node.ObservedDigest = domain.RoutedInstallUnknown, 0, ""
			}
		}
	}
	result.Phase = routedOverallPhase(result, work.Revision)
	return result, nil
}

func (s *Store) routedWorkReadback(work workRecord, desired uint64, scope domain.NodeRecoveryScope, row *mvccpb.KeyValue) (domain.SignedRoutedInstallation, bool) {
	var proof domain.SignedRoutedInstallation
	signer, found := s.writer.head.routedSigner(scope)
	if !found || !durableAuthRecord(row, maxRoutedReceipt) || decode(row.Value, &proof) != nil ||
		proof.Verify(s.writer.head.AuthorityID, signer) != nil {
		return proof, false
	}
	p := proof.Installation.Permit
	if _, valid := routedPermitExpiry(p); !valid || p.AuthorityEpoch != s.writer.head.Epoch ||
		p.AuthorityGeneration != s.writer.head.Generation || p.ReleaseResourceID != work.ResourceID || p.TargetRevision > desired {
		return proof, false
	}
	return proof, p.TargetRevision != work.Revision || p.ReleaseWorkID == work.WorkID && p.PlanHash == work.PlanHash && p.ArtifactDigest == work.ArtifactDigest
}

func (s *Store) readRoutedWorkState(ctx context.Context, keys commitKeys, authScope controller.AtomicCommit,
	conditions []clientv3.Cmp, ops []clientv3.Op,
) ([]*mvccpb.KeyValue, error) {
	reply, err := s.txn(ctx).If(conditions...).Then(ops...).
		Else(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch)).Commit()
	if err != nil {
		return nil, controller.ErrOutcomeUnknown
	}
	if !reply.Succeeded {
		state, err := transactionReads(reply.Responses, 2)
		if err == nil && !validFence(state[0], state[1], authScope) {
			return nil, controller.ErrAuthorizationChanged
		}
		return nil, controller.ErrOutcomeUnknown
	}
	rows, err := transactionReads(reply.Responses, len(ops))
	if err != nil {
		return nil, controller.ErrOutcomeUnknown
	}
	return rows, nil
}

func routedOverallPhase(status *domain.RoutedWorkStatus, revision uint64) domain.RoutedInstallPhase {
	if revision < status.DesiredRevision {
		return domain.RoutedInstallSuperseded
	}
	confirmed := 0
	for _, node := range status.Nodes {
		switch node.Phase {
		case domain.RoutedInstallUnknown:
			return domain.RoutedInstallUnknown
		case domain.RoutedInstallConfirmed:
			confirmed++
		}
	}
	switch {
	case confirmed == len(status.Nodes):
		return domain.RoutedInstallConfirmed
	case confirmed != 0:
		return domain.RoutedInstallPartial
	default:
		return domain.RoutedInstallAwaiting
	}
}

package etcd

import (
	"context"
	"reflect"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func opnsenseDependencyIdentity(p domain.OPNsensePlanPermit) domain.RoutedPlanPermit {
	return domain.RoutedPlanPermit{
		TenantID: p.TenantID, AuthorityEpoch: p.AuthorityEpoch, AuthorityGeneration: p.AuthorityGeneration,
		ReleaseResourceID: p.ReleaseResourceID, ReleaseWorkID: p.ReleaseWorkID, TargetRevision: p.TargetRevision,
		InputGeneration: p.InputGeneration, PlanHash: p.PlanHash, ArtifactDigest: p.ArtifactDigest,
	}
}

func (s *Store) pinOPNsenseDependency(ctx context.Context, upstream domain.RoutedPlanPermit, scope compiler.RouteScope,
) (routedDependency, routedDependencyChecks, error) {
	var empty routedDependency
	var checks routedDependencyChecks
	remote := domain.NodeRecoveryScope{TenantID: upstream.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID}
	assignment, _ := opnsenseAssignmentKeys(s.root, remote, "")
	_, watermark := opnsenseReceiptKeys(s.root, remote, "")
	ready := opnsenseReadinessKey(s.root, remote, upstream.AuthorityEpoch)
	conflict := opnsenseConflictKey(s.root, remote, upstream.AuthorityEpoch)
	names := []string{assignment, watermark, ready, conflict}
	reply, err := s.txn(ctx).Then(routedDependencyReads(names)...).Commit()
	if err != nil || !reply.Succeeded {
		return empty, checks, ErrRoutedDependency
	}
	rows, err := transactionReads(reply.Responses, len(names))
	if err != nil || rows[3] != nil {
		return empty, checks, ErrRoutedDependency
	}
	record, valid := decodeOPNsenseRecord(rows[0], remote)
	if !valid {
		return empty, checks, ErrRoutedDependency
	}
	p := record.Permit
	if p.AuthorityEpoch != upstream.AuthorityEpoch || p.AuthorityGeneration != upstream.AuthorityGeneration ||
		p.ReleaseResourceID != upstream.ReleaseResourceID || p.ReleaseWorkID != upstream.ReleaseWorkID ||
		p.TargetRevision != upstream.TargetRevision || p.InputGeneration != upstream.InputGeneration ||
		p.PlanHash != upstream.PlanHash || p.ArtifactDigest != upstream.ArtifactDigest {
		return empty, checks, ErrRoutedDependency
	}
	receipt, valid := decodeOPNsenseReceipt(rows[1], s.writer.head, remote)
	if !valid || rows[1].ModRevision <= rows[0].ModRevision || !reflect.DeepEqual(receipt.Installation.Permit, p) {
		return empty, checks, ErrRoutedDependency
	}
	digest := digestBytes(rows[1].Value)
	signed, valid := decodeOPNsenseReadiness(rows[2], s.writer.head, remote)
	o := signed.Observation
	if !valid || rows[2].ModRevision <= rows[1].ModRevision || !reflect.DeepEqual(o.Permit, p) ||
		o.ReceiptDigest != digest || o.ManagementDigest != receipt.Installation.ManagementDigest || !o.FreshAt(time.Now()) {
		return empty, checks, ErrRoutedDependency
	}
	for i, name := range names {
		checks.conditions = append(checks.conditions, recordCondition(name, rows[i]))
	}
	history, _ := opnsenseReceiptKeys(s.root, remote, p.OperationID)
	_, operation := opnsenseAssignmentKeys(s.root, remote, p.OperationID)
	proof, err := s.txn(ctx).If(checks.conditions...).Then(routedDependencyReads([]string{operation, history})...).Commit()
	if err != nil || !proof.Succeeded {
		return empty, routedDependencyChecks{}, ErrRoutedDependency
	}
	immutable, err := transactionReads(proof.Responses, 2)
	if err != nil || !sameDurableAssignment(rows[0], immutable[0]) || !sameDurableAssignment(rows[1], immutable[1]) || !o.FreshAt(time.Now()) {
		return empty, routedDependencyChecks{}, ErrRoutedDependency
	}
	checks.conditions = append(checks.conditions, recordCondition(operation, immutable[0]), recordCondition(history, immutable[1]))
	checks.expiresAt = o.Time().Add(domain.OPNsenseReadinessLifetime)
	return routedDependency{Scope: scope, Revision: rows[1].ModRevision, Digest: digest, Platform: compiler.RoutePlatformOPNsense}, checks, nil
}

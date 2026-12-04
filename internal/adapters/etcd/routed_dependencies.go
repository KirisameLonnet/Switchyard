package etcd

import (
	"context"
	"errors"
	"reflect"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

var ErrRoutedDependency = errors.New("routed prerequisite is not currently confirmed")

type routedDependency struct {
	Scope    compiler.LinuxHostScope `json:"scope"`
	Revision int64                   `json:"revision"`
	Digest   string                  `json:"receiptSha256"`
	Platform compiler.RoutePlatform  `json:"platform,omitempty"`
}

type routedDependencyChecks struct {
	conditions                    []clientv3.Cmp
	expiresAt                     time.Time
	localExpiresAt                time.Time
	protectionEnds                time.Time
	latestStageReportRevision     int64
	localPreparationReadyAt       time.Time
	localPreparationReadyRevision int64
	peerActivationObservedAt      time.Time
	peerActivationReportRevision  int64
	requiresOpenWrtPeerRefresh    bool
}

func (checks *routedDependencyChecks) add(other routedDependencyChecks) {
	checks.conditions = append(checks.conditions, other.conditions...)
	checks.latestStageReportRevision = max(checks.latestStageReportRevision, other.latestStageReportRevision)
	checks.localPreparationReadyRevision = max(checks.localPreparationReadyRevision, other.localPreparationReadyRevision)
	if other.localPreparationReadyAt.After(checks.localPreparationReadyAt) {
		checks.localPreparationReadyAt = other.localPreparationReadyAt
	}
	if !other.expiresAt.IsZero() && (checks.expiresAt.IsZero() || other.expiresAt.Before(checks.expiresAt)) {
		checks.expiresAt = other.expiresAt
	}
	if !other.localExpiresAt.IsZero() && (checks.localExpiresAt.IsZero() || other.localExpiresAt.Before(checks.localExpiresAt)) {
		checks.localExpiresAt = other.localExpiresAt
	}
	if !other.protectionEnds.IsZero() && (checks.protectionEnds.IsZero() || other.protectionEnds.Before(checks.protectionEnds)) {
		checks.protectionEnds = other.protectionEnds
	}
}

func (checks routedDependencyChecks) fresh() bool {
	return checks.expiresAt.IsZero() || time.Now().Before(checks.expiresAt)
}

func routedReadyKey(root, tenant, node, namespace string) string {
	return root + "/tenants/" + component(tenant) + "/nodes/" + component(node) +
		"/namespaces/" + component(namespace) + "/routed-ready"
}

func validRoutedDependencies(scopes []compiler.RouteScope, steps []domain.NativePlanStep, mixed bool, dependencies []routedDependency) bool {
	if len(scopes) != len(dependencies) {
		return false
	}
	expected, err := routeDependencyPlatforms(scopes, steps, mixed)
	if err != nil {
		return false
	}
	for i, dependency := range dependencies {
		if dependency.Scope != scopes[i] || dependency.Platform != expected[i].Platform ||
			dependency.Revision <= 0 || !validDigest(dependency.Digest) {
			return false
		}
	}
	return true
}

func routeDependencyPlatforms(scopes []compiler.RouteScope, steps []domain.NativePlanStep, mixed bool) ([]compiler.RouteScopePlatform, error) {
	if mixed {
		platforms, err := compiler.MixedRoutePrerequisites(scopes, steps)
		for i := range platforms {
			if platforms[i].Platform == compiler.RoutePlatformLinux {
				// The original encoding omits the Linux platform identifier.
				platforms[i].Platform = ""
			}
		}
		return platforms, err
	}
	platforms := make([]compiler.RouteScopePlatform, len(scopes))
	for i, scope := range scopes {
		platforms[i].Scope = scope
	}
	return platforms, nil
}

func appendLinuxDependencyConditions(conditions []clientv3.Cmp, root, tenant string, dependency routedDependency) []clientv3.Cmp {
	scope := dependency.Scope
	key := routedReadyKey(root, tenant, scope.NodeID, scope.NamespaceID)
	return append(conditions, clientv3.Compare(clientv3.ModRevision(key), "=", dependency.Revision),
		clientv3.Compare(clientv3.Value(key), "=", dependency.Digest), clientv3.Compare(clientv3.LeaseValue(key), "=", 0))
}

// pinReleaseDependencies seals receipt identities at issuance. A refreshed
// native observation can extend readiness for the same immutable receipt.
func (s *Store) pinReleaseDependencies(ctx context.Context, permit domain.RoutedPlanPermit, scopes []compiler.RouteScope,
	steps []domain.NativePlanStep, mixed bool,
) ([]routedDependency, routedDependencyChecks, error) {
	if len(scopes) == 0 {
		return nil, routedDependencyChecks{}, nil
	}
	if !mixed {
		pinned, conditions, err := s.pinRoutedDependencies(ctx, permit, scopes)
		return pinned, routedDependencyChecks{conditions: conditions}, err
	}
	platforms, err := routeDependencyPlatforms(scopes, steps, true)
	if err != nil {
		return nil, routedDependencyChecks{}, ErrRoutedDependency
	}
	var linux []compiler.RouteScope
	for _, entry := range platforms {
		if entry.Platform == "" {
			linux = append(linux, entry.Scope)
		}
	}
	pinned, conditions, err := s.pinRoutedDependencies(ctx, permit, linux)
	if err != nil {
		return nil, routedDependencyChecks{}, err
	}
	checks := routedDependencyChecks{conditions: conditions}
	dependencies := make([]routedDependency, 0, len(scopes))
	for _, entry := range platforms {
		if entry.Platform == "" {
			dependencies, pinned = append(dependencies, pinned[0]), pinned[1:]
			continue
		}
		dependency, sample, err := s.pinOPNsenseDependency(ctx, permit, entry.Scope)
		if err != nil {
			return nil, routedDependencyChecks{}, err
		}
		dependencies = append(dependencies, dependency)
		checks.add(sample)
	}
	return dependencies, checks, nil
}

func (s *Store) recheckReleaseDependencies(ctx context.Context, permit domain.RoutedPlanPermit, dependencies []routedDependency) (routedDependencyChecks, error) {
	var checks routedDependencyChecks
	for _, dependency := range dependencies {
		if dependency.Platform == "" {
			checks.conditions = appendLinuxDependencyConditions(checks.conditions, s.root, permit.TenantID, dependency)
			continue
		}
		if dependency.Platform != compiler.RoutePlatformOPNsense {
			return routedDependencyChecks{}, ErrRoutedDependency
		}
		current, sample, err := s.pinOPNsenseDependency(ctx, permit, dependency.Scope)
		if err != nil || current != dependency {
			return routedDependencyChecks{}, ErrRoutedDependency
		}
		checks.add(sample)
	}
	return checks, nil
}

// pinRoutedDependencies verifies the exact durable receipt, native watermark,
// and current authorization of each remote scope. A node reads the much
// smaller ready key through its narrow ACL, while the issuer compares the
// underlying history and assignment in addition to that key.
func (s *Store) pinRoutedDependencies(ctx context.Context, permit domain.RoutedPlanPermit, scopes []compiler.LinuxHostScope,
) ([]routedDependency, []clientv3.Cmp, error) {
	if len(scopes) == 0 {
		return nil, nil, nil
	}
	pending := ErrRoutedDependency
	names := make([]string, 0, len(scopes)*3)
	for _, scope := range scopes {
		remote := domain.RoutedPlanPermit{TenantID: permit.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID}
		assignment, _ := routedKeys(s.root, remote.TenantID, remote.NodeID, remote.NamespaceID, "")
		_, watermark := routedReceiptKeys(s.root, remote)
		names = append(names, assignment, watermark, routedReadyKey(s.root, remote.TenantID, remote.NodeID, remote.NamespaceID))
	}
	reply, err := s.txn(ctx).Then(routedDependencyReads(names)...).Commit()
	if err != nil || !reply.Succeeded {
		return nil, nil, pending
	}
	rows, err := transactionReads(reply.Responses, len(names))
	if err != nil {
		return nil, nil, pending
	}
	dependencies := make([]routedDependency, 0, len(scopes))
	var conditions []clientv3.Cmp
	receipts := make([]string, 0, len(scopes))
	for i, scope := range scopes {
		assignment, watermark, gate := rows[i*3], rows[i*3+1], rows[i*3+2]
		pinned, valid := decodeRoutedRecord(assignment, permit.TenantID, scope.NodeID, scope.NamespaceID)
		if !valid || !durableAuthRecord(watermark, maxRoutedReceipt) || !durableAuthRecord(gate, 64) ||
			watermark.ModRevision != gate.ModRevision || watermark.ModRevision <= assignment.ModRevision {
			return nil, nil, pending
		}
		p := pinned.Permit
		if p.AuthorityGeneration != permit.AuthorityGeneration || p.AuthorityEpoch != permit.AuthorityEpoch ||
			p.ReleaseResourceID != permit.ReleaseResourceID || p.ReleaseWorkID != permit.ReleaseWorkID ||
			p.TargetRevision != permit.TargetRevision || p.InputGeneration != permit.InputGeneration ||
			p.PlanHash != permit.PlanHash || p.ArtifactDigest != permit.ArtifactDigest {
			return nil, nil, pending
		}
		signer, found := s.writer.head.routedSigner(p.RecoveryScope())
		var proof domain.SignedRoutedInstallation
		if !found || decode(watermark.Value, &proof) != nil || !reflect.DeepEqual(proof.Installation.Permit, p) ||
			proof.Verify(s.writer.head.AuthorityID, signer) != nil || string(gate.Value) != digestBytes(watermark.Value) {
			return nil, nil, pending
		}
		dependencies = append(dependencies, routedDependency{Scope: scope, Revision: gate.ModRevision, Digest: string(gate.Value)})
		receipt, _ := routedReceiptKeys(s.root, p)
		receipts = append(receipts, receipt)
		conditions = append(conditions, recordCondition(names[i*3], assignment), recordCondition(names[i*3+1], watermark))
	}
	for _, dependency := range dependencies {
		conditions = appendLinuxDependencyConditions(conditions, s.root, permit.TenantID, dependency)
	}
	proofRows, err := s.txn(ctx).If(conditions...).Then(routedDependencyReads(receipts)...).Commit()
	if err != nil || !proofRows.Succeeded {
		return nil, nil, pending
	}
	proofs, err := transactionReads(proofRows.Responses, len(receipts))
	if err != nil {
		return nil, nil, pending
	}
	for i, proof := range proofs {
		if !durableAuthRecord(proof, maxRoutedReceipt) || !sameDurableAssignment(rows[i*3+1], proof) {
			return nil, nil, pending
		}
		conditions = append(conditions, recordCondition(receipts[i], proof))
	}
	return dependencies, conditions, nil
}

func routedDependencyReads(keys []string) []clientv3.Op {
	ops := make([]clientv3.Op, 0, len(keys))
	for _, key := range keys {
		ops = append(ops, clientv3.OpGet(key))
	}
	return ops
}

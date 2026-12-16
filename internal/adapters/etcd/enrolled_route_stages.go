package etcd

import (
	"context"
	"slices"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func enrolledStagePlatform(platform domain.NodeEnrollmentPlatform) compiler.RoutePlatform {
	switch platform {
	case domain.NodeEnrollmentLinux:
		return compiler.RoutePlatformLinux
	case domain.NodeEnrollmentOPNsense:
		return compiler.RoutePlatformOPNsense
	case domain.NodeEnrollmentOpenWrt:
		return compiler.RoutePlatformOpenWrt
	default:
		return ""
	}
}

// enrolledStageSigners is called with scopes from a verified staged release.
// It augments signature lookup without changing the recovery authority head.
func (s *Store) enrolledStageSigners(ctx context.Context, tenant string, scopes []compiler.StagedRouteScope, historical bool) (*Store, error) {
	if len(scopes) == 0 || len(scopes) > maxRecoveryScopes {
		return nil, domain.ErrRouteStagePermit
	}
	var guards []clientv3.Cmp
	var signers []domain.NodeRecoverySigner
	var expiry time.Time
	for _, scope := range scopes {
		nodeScope := domain.NodeRecoveryScope{TenantID: tenant, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID}
		if _, static := s.writer.head.routedSigner(nodeScope); static {
			continue
		}
		node, pins, err := s.nodeEnrollmentForScope(ctx, nodeScope)
		if err != nil {
			return nil, err
		}
		platform := enrolledStagePlatform(node.Spec.Platform)
		if node.Authority != s.IdentityAuthority() || platform == "" || platform != scope.Platform ||
			!historical && node.State(time.Now()) != "connected" {
			return nil, domain.ErrNodeEnrollmentDenied
		}
		guards = append(guards, pins...)
		signers = append(signers, node.ReceiptSigner())
		expiresAt := node.CurrentCertificate.ExpiresAt
		if expiry.IsZero() || expiresAt.Before(expiry) {
			expiry = expiresAt
		}
	}
	if len(signers) == 0 {
		return s, nil
	}
	fence := *s.writer
	fence.head.RoutedSigners = append(slices.Clone(s.writer.head.RoutedSigners), signers...)
	scoped := *s
	scoped.writer = &fence
	scoped.enrollment = &enrolledPolicyExecutionFence{guards: guards, expiresAt: expiry, historical: historical}
	return &scoped, nil
}

func stagedActivationScopes(steps []compiler.StagedRouteStep) []compiler.StagedRouteScope {
	scopes := make([]compiler.StagedRouteScope, 0, len(steps))
	for _, step := range steps {
		scopes = append(scopes, step.Scope)
	}
	return scopes
}

// EnrolledRouteStageStore pins the caller's current certificate and assignment
// before allowing it to use the ordinary staged claim and reporting methods.
func (s *Store) EnrolledRouteStageStore(ctx context.Context, scope domain.NodeRecoveryScope, certificate string) (*Store, error) {
	if s == nil || s.writer == nil || ctx == nil || !validDigest(certificate) {
		return nil, domain.ErrNodeEnrollmentDenied
	}
	if _, static := s.writer.head.routedSigner(scope); static {
		return nil, domain.ErrNodeEnrollmentDenied
	}
	node, guards, err := s.servedEnrollmentForCertificate(ctx, certificate)
	if err != nil {
		return nil, err
	}
	platform := enrolledStagePlatform(node.Spec.Platform)
	if node.Scope != scope || node.Authority != s.IdentityAuthority() || platform == "" ||
		node.State(time.Now()) != "connected" || node.CurrentCertificate.SHA256() != certificate {
		return nil, domain.ErrNodeEnrollmentDenied
	}
	head := s.writer.head
	head.RoutedSigners = append(slices.Clone(head.RoutedSigners), node.ReceiptSigner())
	return s.stageStoreForAssignment(ctx, scope, head, guards, platform)
}

// StaticRouteStageStore gives a configured node access to established
// prerequisites signed by enrolled workers in the same staged release.
func (s *Store) StaticRouteStageStore(ctx context.Context, scope domain.NodeRecoveryScope) (*Store, error) {
	if _, static := s.writer.head.routedSigner(scope); !static {
		return nil, domain.ErrNodeEnrollmentDenied
	}
	return s.stageStoreForAssignment(ctx, scope, s.writer.head, nil, "")
}

func (s *Store) stageStoreForAssignment(ctx context.Context, scope domain.NodeRecoveryScope, head WriterHead,
	guards []clientv3.Cmp, platform compiler.RoutePlatform,
) (*Store, error) {
	key := routeStageAssignmentKey(s.root, scope)
	guards = append(guards, pfScopeNotRetired(s.root, scope))
	view, err := s.txn(ctx).If(guards...).Then(clientv3.OpGet(key)).Commit()
	if err != nil {
		return nil, err
	}
	if !view.Succeeded {
		return nil, domain.ErrNodeEnrollmentDenied
	}
	rows, err := transactionReads(view.Responses, 1)
	if err != nil {
		return nil, err
	}
	row := rows[0]
	if row == nil {
		return nil, domain.ErrRouteStageNotIssued
	}
	assigned, err := readStagedRouteAssignmentForHead(row, head, scope, s.writer.digest)
	if err != nil {
		return nil, domain.ErrRouteStagePermit
	}
	if platform != "" && assigned.Assignment.Platform != string(platform) {
		return nil, domain.ErrNodeEnrollmentDenied
	}
	r := assigned.Assignment.Release
	publication, err := s.pinRoutedRelease(ctx, stagedReleaseKeys(s.root, scope.TenantID, r), r.Revision, r.InputGeneration,
		scope.TenantID, r.ResourceID, r.WorkID, r.PlanHash, r.ArtifactDigest)
	if err != nil {
		return nil, err
	}
	steps, err := compiler.StagedRouteReleaseActivations(publication.raw, scope.TenantID, r.PlanHash)
	if err != nil {
		return nil, domain.ErrRouteStagePermit
	}
	scopes := stagedActivationScopes(steps)
	if !slices.Contains(scopes, stageProjectionScope(scope, assigned.Assignment.Platform)) {
		return nil, domain.ErrRouteStagePermit
	}
	scoped, err := s.enrolledStageSigners(ctx, scope.TenantID, scopes, false)
	if err != nil {
		return nil, err
	}
	if scoped != s {
		guards = append(guards, recordCondition(key, row))
		scoped.enrollment.guards = uniqueDevicePolicyGuards(append(scoped.enrollment.guards, guards...))
	}
	return scoped, nil
}

package etcd

import (
	"context"
	"reflect"
	"slices"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/auth/authorizer"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// pinMeshStagedLocal protects the exact local revision when publishing a
// mesh successor. The distinct staged proof never authorizes a standalone
// permit or a standalone native checkpoint.
func (s *Store) pinMeshStagedLocal(ctx context.Context, request controller.AtomicCommit, scope domain.NodeRecoveryScope,
	staged *domain.OPNsenseStagedLocalBaseline, sources []domain.OPNsensePolicySource,
) ([]clientv3.Cmp, error) {
	if staged == nil {
		return nil, domain.ErrPFContinuationInactive
	}
	target := request
	target.ResourceID = domain.EnrolledPolicyTargetResourceID(scope)
	auth, err := authorizer.New(s)
	if err != nil {
		return nil, err
	}
	if err := useDevicePolicyGrant(ctx, auth.AuthorizeCommit, target, target.ResourceID, controller.CommitIntentOperation); err != nil {
		return nil, err
	}
	if err := useDevicePolicyGrant(ctx, auth.AuthorizeIntentRead, target, target.ResourceID, controller.IntentReadOperation); err != nil {
		return nil, err
	}
	guards, matched, err := s.pinSealedDevicePolicyTarget(ctx, target, scope, false)
	if err != nil {
		return nil, err
	}
	if !matched {
		return nil, ErrDevicePolicyTargetOccupied
	}
	if staged.Program != nil {
		for _, source := range sources {
			if slices.ContainsFunc(staged.Program.Model.Sources, func(local domain.OPNsensePolicySource) bool {
				return local.Source.Overlaps(source.Source)
			}) {
				return nil, &devicePolicyTargetConflict{Source: source.Source}
			}
		}
	}
	history, err := s.pinStagedLocalPublication(ctx, scope, staged)
	if err != nil {
		return nil, publicPFContinuationError(err)
	}
	return append(guards, history...), nil
}

func (s *Store) pinStagedLocalPublication(ctx context.Context, scope domain.NodeRecoveryScope, staged *domain.OPNsenseStagedLocalBaseline,
) ([]clientv3.Cmp, error) {
	p := staged.Proof.Activation.Receipt.Permit
	a := p.Assignment
	local := a.PFContinuation.LocalRelease
	worker, err := s.enrolledStageSigners(ctx, scope.TenantID, []compiler.StagedRouteScope{stageProjectionScope(scope, "opnsense")}, true)
	if err != nil {
		return nil, err
	}
	signer, found := worker.writer.head.routedSigner(scope)
	if !found || a.Scope != scope || !activeRouteStageAssignment(worker.writer.head, a) ||
		staged.Proof.Verify(a, signer) != nil {
		return nil, domain.ErrPFContinuationInactive
	}
	pub, err := s.pinRoutedRelease(ctx, stagedReleaseKeys(s.root, scope.TenantID, local), local.Revision, local.InputGeneration,
		scope.TenantID, local.ResourceID, local.WorkID, local.PlanHash, local.ArtifactDigest)
	if err != nil {
		return nil, domain.ErrPFContinuationInactive
	}
	artifact, err := compiler.VerifyPFContinuationLocalRelease(pub.raw, scope.TenantID, local.ResourceID, local.PlanHash)
	if err != nil || !reflect.DeepEqual(artifact.Projection.LocalProgram, staged.Program) {
		return nil, domain.ErrPFRetainedMeshChanged
	}
	receiptKey := routeStageReceiptKey(s.root, scope, p.OperationID)
	historyKey := pfContinuationIntentHistory(s.root, scope, local.WorkID)
	view, err := s.txn(ctx).If(pub.conditions...).Then(clientv3.OpGet(receiptKey), clientv3.OpGet(historyKey)).Commit()
	if err != nil || !view.Succeeded {
		return nil, domain.ErrPFContinuationInactive
	}
	rows, err := transactionReads(view.Responses, 2)
	if err != nil || !immutableKV(rows[0]) || !immutableKV(rows[1]) || rows[1].CreateRevision != pub.releaseRevision {
		return nil, domain.ErrPFContinuationInactive
	}
	signed, valid := readSignedRouteStage(rows[0], worker.writer.head)
	intent, intentErr := decodePFContinuationIntent(rows[1].Value, scope)
	if !valid || !reflect.DeepEqual(signed, staged.Proof.Activation) || intentErr != nil || intent.Assignment.Assignment != a {
		return nil, domain.ErrPFContinuationInactive
	}
	pins := append(pub.conditions, recordCondition(receiptKey, rows[0]), recordCondition(historyKey, rows[1]))
	if worker != s {
		pins = append(pins, worker.enrollment.guards...)
	}
	return pins, nil
}

// A later signed mesh activation can continue to attest a local revision
// after removing the mesh routes. Its projected local program is rechecked.
func (s *Store) stagedLocalWorkReadback(ctx context.Context, p domain.RouteStagePermit) (domain.RouteStageRelease, bool) {
	var empty domain.RouteStageRelease
	scope := p.Target.Scope
	a := p.Assignment
	base, err := s.pinRouteStageAssignment(ctx, a)
	if err != nil {
		return empty, false
	}
	issued, err := time.Parse(time.RFC3339Nano, p.IssuedAt)
	if err != nil {
		return empty, false
	}
	artifact, _, err := compiler.VerifyAssignedStagedRoutePermit(base.record.Projection, p, issued)
	if err != nil || artifact.OPNsense == nil || artifact.OPNsense.Native.Policy == nil || artifact.OPNsense.Native.Policy.StagedLocal == nil {
		return empty, false
	}
	staged := artifact.OPNsense.Native.Policy.StagedLocal
	proof, err := s.pinStagedLocalPublication(ctx, scope, staged)
	if err != nil {
		return empty, false
	}
	guards, err := compactGuardComparisons(append(base.conditions, proof...))
	if err != nil {
		return empty, false
	}
	view, err := s.txn(ctx).If(guards...).Then(clientv3.OpGet(routeStageAssignmentKey(s.root, scope))).Commit()
	if err != nil || !view.Succeeded {
		return empty, false
	}
	return staged.Proof.Activation.Receipt.Permit.Assignment.PFContinuation.LocalRelease, true
}

package etcd

import (
	"context"
	"slices"
	"strings"

	"switchyard/internal/controller"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

type pfContinuationBasis struct {
	store       *Store
	publication pinnedRoutedRelease
	assignment  stagedRouteAssignment
	preflight   compiler.PFContinuationPreflight
	evidence    compiler.PFContinuationEvidence
	watermark   *mvccpb.KeyValue
	checks      routedDependencyChecks
	meshSources []domain.OPNsensePolicySource
}

// readPFContinuationBasis starts at the enrolled PF assignment, then follows
// only the activation identities from its verified public release.
func (s *Store) readPFContinuationBasis(ctx context.Context, scope domain.NodeRecoveryScope,
) (pfContinuationBasis, error) {
	var empty pfContinuationBasis
	assignmentKey := routeStageAssignmentKey(s.root, scope)
	watermarkKey := routeStageConfirmedKey(s.root, scope)
	unretired := pfScopeNotRetired(s.root, scope)
	view, err := s.txn(ctx).If(unretired).Then(clientv3.OpGet(assignmentKey), clientv3.OpGet(watermarkKey)).Commit()
	if err != nil {
		return empty, err
	}
	scopeLabel := formatEtcdNodeScope(scope)
	if !view.Succeeded {
		logPFContinuationRejection(ctx, "scope-retired", scopeLabel, "", domain.ErrPFContinuationScopeRetired)
		return empty, domain.ErrPFContinuationScopeRetired
	}
	rows, err := transactionReads(view.Responses, 2)
	if err != nil || rows[0] == nil || rows[1] == nil {
		logPFContinuationRejection(ctx, "missing-assignment-or-watermark", scopeLabel, "", domain.ErrPFContinuationInactive)
		return empty, domain.ErrPFContinuationInactive
	}
	pf := stageProjectionScope(scope, string(compiler.RoutePlatformOPNsense))
	worker, err := s.enrolledStageSigners(ctx, scope.TenantID, []compiler.StagedRouteScope{pf}, false)
	if err != nil {
		return empty, err
	}
	assignment, err := worker.readStagedRouteAssignment(rows[0], scope)
	if err != nil || assignment.Assignment.Platform != string(pf.Platform) {
		logPFContinuationRejection(ctx, "assignment-platform-mismatch", scopeLabel, "", domain.ErrPFContinuationInactive)
		return empty, domain.ErrPFContinuationInactive
	}
	a := assignment.Assignment
	anchor := a.Release
	publication, err := s.pinRoutedRelease(ctx, stagedReleaseKeys(s.root, scope.TenantID, anchor), anchor.Revision,
		anchor.InputGeneration, scope.TenantID, anchor.ResourceID, anchor.WorkID, anchor.PlanHash, anchor.ArtifactDigest)
	if err != nil {
		logPFContinuationRejection(ctx, "release-not-pinned", scopeLabel, anchor.WorkID, domain.ErrPFContinuationInactive)
		return empty, domain.ErrPFContinuationInactive
	}
	steps, err := compiler.StagedRouteReleaseActivations(publication.raw, scope.TenantID, anchor.PlanHash)
	if err != nil || !slices.Contains(stagedActivationScopes(steps), pf) {
		logPFContinuationRejection(ctx, "activation-scope-missing", scopeLabel, anchor.WorkID, domain.ErrPFRetainedMeshChanged)
		return empty, domain.ErrPFRetainedMeshChanged
	}
	worker, err = s.enrolledStageSigners(ctx, scope.TenantID, stagedActivationScopes(steps), false)
	if err != nil {
		return empty, err
	}
	artifact, operation, err := compiler.VerifyAssignedStagedRouteOperation(assignment.Projection, a, domain.ActivateIngress)
	if err != nil {
		return empty, err
	}
	if artifact.OPNsense == nil || artifact.OPNsense.Native.Policy == nil {
		logPFContinuationRejection(ctx, "opnsense-policy-missing", scopeLabel, anchor.WorkID, domain.ErrPFRetainedMeshChanged)
		return empty, domain.ErrPFRetainedMeshChanged
	}
	policy := artifact.OPNsense.Native.Policy
	mesh := compiler.OPNsenseMeshAffectedProgram(policy.Program, policy.MeshLocal)
	if policy.ContinuationProtection != nil {
		mesh = policy.ContinuationProtection.Mesh
	}
	active, checks, err := worker.readRetainedStageActivation(ctx, anchor, operation.Local.Identity(scope.TenantID))
	activeProjection := assignment.Projection
	predecessor, signed := readSignedRouteStage(rows[1], worker.writer.head)
	if signed && predecessor.Receipt.Permit.Assignment != a && a.PFContinuation != (domain.PFRouteContinuation{}) {
		rollback, rollbackErr := worker.pinPFContinuationRollback(ctx, scope)
		state := rollback.observation
		if rollbackErr != nil || rollback.head != a || !sameDurableAssignment(rows[1], state.confirmed) {
			logPFContinuationRejection(ctx, "rollback-mismatch", scopeLabel, anchor.WorkID, domain.ErrPFContinuationInactive)
			return empty, domain.ErrPFContinuationInactive
		}
		active, checks, err = worker.readPFContinuationRollbackObservation(ctx, state)
		activeProjection = rollback.assignment.Projection
	}
	if err != nil || !signed || active.Receipt.Receipt.Permit.Assignment != predecessor.Receipt.Permit.Assignment ||
		active.Ready.ReadyRevision != rows[1].ModRevision || digestBytes(rows[1].Value) != active.Ready.ReceiptDigest {
		logPFContinuationRejection(ctx, "watermark-mismatch", scopeLabel, anchor.WorkID, domain.ErrPFContinuationInactive)
		return empty, domain.ErrPFContinuationInactive
	}
	checks.conditions = append(checks.conditions, publication.conditions...)
	checks.conditions = append(checks.conditions, unretired, recordCondition(assignmentKey, rows[0]), recordCondition(watermarkKey, rows[1]))
	out := pfContinuationBasis{store: worker, publication: publication, assignment: assignment, watermark: rows[1], checks: checks, meshSources: mesh.Model.Sources,
		preflight: compiler.PFContinuationPreflight{Predecessor: active.Receipt, PriorArtifact: activeProjection},
		evidence:  compiler.PFContinuationEvidence{ActiveProjection: activeProjection, Active: active},
	}
	for _, step := range steps {
		if step.Scope == pf {
			continue
		}
		peer, pins, err := worker.readRetainedStageActivation(ctx, anchor, step.Identity(scope.TenantID))
		if err != nil {
			logPFContinuationRejection(ctx, "peer-activation-not-ready", scopeLabel, anchor.WorkID, domain.ErrPFRetainedPeerNotReady)
			return empty, domain.ErrPFRetainedPeerNotReady
		}
		out.evidence.Peers = append(out.evidence.Peers, peer)
		out.checks.add(pins)
	}
	if worker != s {
		out.checks.conditions = append(out.checks.conditions, worker.enrollment.guards...)
	}
	return out, nil
}

// readRetainedStageActivation pins a signed activation and a fresh sample
// without recursively interpreting that node's dependencies as a new permit.
// The pure compiler verifies the release graph and the signed projection.
func (s *Store) readRetainedStageActivation(ctx context.Context, release domain.RouteStageRelease, target domain.RouteStageIdentity,
) (compiler.RetainedStageActivation, routedDependencyChecks, error) {
	var empty compiler.RetainedStageActivation
	var checks routedDependencyChecks
	assignmentKey := routeStageAssignmentKey(s.root, target.Scope)
	view, err := s.txn(ctx).Then(clientv3.OpGet(assignmentKey)).Commit()
	if err != nil {
		return empty, checks, err
	}
	assigned, err := transactionReads(view.Responses, 1)
	if err != nil {
		return empty, checks, err
	}
	record, err := s.readStagedRouteAssignment(assigned[0], target.Scope)
	if err != nil || record.Assignment.Release != release || record.Assignment.Platform != target.Platform {
		return empty, checks, ErrRoutedDependency
	}
	a := record.Assignment
	readyKey := routeStageReadyKey(s.root, target, a.Fence)
	watermarkKey := routeStageConfirmedKey(s.root, target.Scope)
	sampleKey := routeStageObservationKey(s.root, target, a.Fence)
	conflictKey := routeStageConflictKey(s.root, target, a.Fence)
	guardChangeKey := routeStageGuardChangeKey(s.root, target, a.Fence)
	permitKey := routeStagePermitKey(s.root, target)
	keys := []string{readyKey, watermarkKey, sampleKey, conflictKey, guardChangeKey, permitKey, routeStageAssignmentHistory(s.root, a)}
	assignmentCondition := recordCondition(assignmentKey, assigned[0])
	view, err = s.txn(ctx).If(assignmentCondition).Then(routedDependencyReads(keys)...).Commit()
	if err != nil || !view.Succeeded {
		return empty, checks, ErrRoutedDependency
	}
	rows, err := transactionReads(view.Responses, len(keys))
	if err != nil || !sameDurableAssignment(rows[1], rows[0]) || rows[3] != nil || !stagedAssignmentMatchesHistory(assigned[0], rows[6]) {
		return empty, checks, ErrRoutedDependency
	}
	ready := rows[0]
	proof, verified := readSignedRouteStage(ready, s.writer.head)
	p := proof.Receipt.Permit
	current, issued := readRouteStageRecord(rows[5], s.writer.head)
	if !verified || !issued || !current.Permit.Equal(p) || p.Target != target || p.Assignment != a || ready.ModRevision <= rows[5].ModRevision {
		return empty, checks, ErrRoutedDependency
	}
	observed := proof.Receipt.ObservedAt
	var sample *domain.SignedRouteStageObservation
	if rows[2] != nil {
		parsed, err := readRouteStageObservation(rows[2], ready, proof, s.writer.head)
		if err != nil {
			return empty, checks, ErrRoutedDependency
		}
		sample = &parsed
		observed = parsed.Observation.ObservedAt
	}
	if p.RecoveryFrom != "" && sample == nil {
		return empty, checks, ErrRoutedDependency
	}
	if rows[4] != nil {
		change, guard, err := s.pinGuardChangeHistory(ctx, proof, rows[4])
		if err != nil || change.Action != "resume" || sample == nil ||
			sample.Observation.GuardChangeFence != change.Fence || sample.Observation.NativeGuardDigest == "" {
			return empty, checks, ErrRoutedDependency
		}
		checks.conditions = append(checks.conditions, guard)
	}
	horizon, fresh := routeStageFreshness(observed, time.Now())
	signer, ok := s.writer.head.routedSigner(target.Scope)
	if !fresh || !ok {
		return empty, checks, ErrRoutedDependency
	}
	receiptKey := routeStageReceiptKey(s.root, target.Scope, p.OperationID)
	historyKey := routeStageOperationKey(s.root, target.Scope, p.OperationID)
	view, err = s.txn(ctx).If(assignmentCondition).Then(clientv3.OpGet(receiptKey), clientv3.OpGet(historyKey)).Commit()
	if err != nil || !view.Succeeded {
		return empty, checks, ErrRoutedDependency
	}
	history, err := transactionReads(view.Responses, 2)
	if err != nil || !sameDurableAssignment(ready, history[0]) || !sameDurableAssignment(rows[5], history[1]) {
		return empty, checks, ErrRoutedDependency
	}
	checks.conditions = append(checks.conditions, assignmentCondition, recordCondition(receiptKey, history[0]), recordCondition(historyKey, history[1]))
	for i, key := range keys {
		checks.conditions = append(checks.conditions, recordCondition(key, rows[i]))
	}
	checks.expiresAt = horizon
	checks.latestStageReportRevision = ready.ModRevision
	if sample != nil {
		checks.latestStageReportRevision = rows[2].ModRevision
	}
	return compiler.RetainedStageActivation{Ready: domain.RouteStagePin{Identity: target, AssignmentFence: a.Fence,
		AttemptFence: p.AttemptFence, ReceiptDigest: digestBytes(ready.Value), ReadyRevision: ready.ModRevision},
		Receipt: proof, Observation: sample, Signer: signer}, checks, nil
}

// pinDevicePolicyContinuation is used only after the usual no-mesh owner
// check fails. The independently sealed local resource and the existing mesh
// owner must both refer to this exact PF scope.
func (s *Store) pinDevicePolicyContinuation(ctx context.Context, request controller.AtomicCommit,
	scope domain.NodeRecoveryScope, subject domain.RoleBindingSubject,
) (*pfContinuationBasis, []clientv3.Cmp, error) {
	if request.ResourceID == "" || request.ResourceID != domain.EnrolledPolicyTargetResourceID(scope) || scope.NamespaceID != "root" {
		return nil, nil, nil
	}
	ownerPins, matched, err := s.pinSealedDevicePolicyTarget(ctx, request, scope, false)
	if err != nil || !matched {
		return nil, nil, err
	}
	keys := keysFor(s.root, request, 0, "")
	ownerKey := meshRoutingOwnerKey(s.root, scope.NodeID, scope.NamespaceID)
	nodeKey := devicePolicyTargetNodeKey(s.root, scope)
	durable, err := s.readAuthorizedWorkRanges(ctx, request, keys, ownerPins, []clientv3.Op{clientv3.OpGet(nodeKey), clientv3.OpGet(ownerKey)})
	if err != nil {
		return nil, nil, err
	}
	node, owner := oneWorkListRow(durable[0]), oneWorkListRow(durable[1])
	seal, valid := decodeDevicePolicyTargetOwner(node, scope)
	if !valid || seal.ResourceID != request.ResourceID || !immutableKV(owner) {
		return nil, nil, nil
	}
	prefix, encoded, separated := strings.Cut(string(owner.Value), ".")
	resource, canonical := canonicalCatalogComponent(encoded)
	if !separated || !canonical || prefix != component(scope.TenantID) || resource == request.ResourceID {
		return nil, nil, nil
	}
	capability, capPins, err := s.pinPFContinuationCapability(ctx, scope, subject)
	if err != nil {
		return nil, nil, err
	}
	basis, err := s.readPFContinuationBasis(ctx, scope)
	if err != nil {
		return nil, nil, err
	}
	if basis.assignment.Assignment.Release.ResourceID != resource {
		logPFContinuationRejection(ctx, "mesh-owner-mismatch", formatEtcdNodeScope(scope, "resource", request.ResourceID, "subject", subject.SubjectID),
			basis.assignment.Assignment.Release.WorkID, domain.ErrPFRetainedMeshChanged)
		return nil, nil, domain.ErrPFRetainedMeshChanged
	}
	basis.evidence.Capability = capability
	checks := append(basis.checks.conditions, ownerPins...)
	checks = append(checks, capPins...)
	checks = append(checks, recordCondition(nodeKey, node), recordCondition(ownerKey, owner))
	return &basis, uniqueDevicePolicyGuards(checks), nil
}

func validatePFContinuationDeviceSources(mesh []domain.OPNsensePolicySource, binding compiler.DevicePolicyBinding) error {
	for _, source := range binding.Sources {
		for _, retained := range mesh {
			if source.Overlaps(retained.Source) {
				return &devicePolicyTargetConflict{Source: source}
			}
		}
	}
	return nil
}

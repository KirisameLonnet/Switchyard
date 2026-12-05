package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

type pinnedPFContinuation struct {
	intent pfContinuationIntent
	checks routedDependencyChecks
}

func (s *Store) readPFContinuationIntent(ctx context.Context, scope domain.NodeRecoveryScope,
) (pinnedPFContinuation, error) {
	var empty pinnedPFContinuation
	key := pfContinuationIntentKey(s.root, scope)
	active := pfScopeNotRetired(s.root, scope)
	view, err := s.txn(ctx).If(active).Then(clientv3.OpGet(key)).Commit()
	if err != nil {
		return empty, err
	}
	if !view.Succeeded {
		return empty, domain.ErrPFContinuationScopeRetired
	}
	rows, err := transactionReads(view.Responses, 1)
	if err != nil {
		return empty, err
	}
	current := rows[0]
	if current == nil {
		return empty, nil
	}
	intent, err := decodePFContinuationIntent(current.Value, scope)
	if err != nil || !durableAuthRecord(current, routeStageRecordLimit) {
		return empty, domain.ErrPFContinuationInactive
	}
	local := intent.Assignment.Assignment.PFContinuation.LocalRelease
	history := pfContinuationIntentHistory(s.root, scope, local.WorkID)
	pin := recordCondition(key, current)
	view, err = s.txn(ctx).If(pin).Then(clientv3.OpGet(history)).Commit()
	if err != nil || !view.Succeeded {
		return empty, domain.ErrPFContinuationInactive
	}
	rows, err = transactionReads(view.Responses, 1)
	if err != nil || !sameDurableAssignment(current, rows[0]) {
		return empty, domain.ErrPFContinuationInactive
	}
	return pinnedPFContinuation{intent: intent, checks: routedDependencyChecks{conditions: []clientv3.Cmp{
		active, pin, recordCondition(history, rows[0]),
	}}}, nil
}

func decodePFContinuationIntent(raw []byte, scope domain.NodeRecoveryScope) (pfContinuationIntent, error) {
	var intent, empty pfContinuationIntent
	if decode(raw, &intent) != nil {
		return empty, domain.ErrPFContinuationInactive
	}
	a := intent.Assignment.Assignment
	if !a.Valid() || a.Scope != scope || a.PFContinuation == (domain.PFRouteContinuation{}) ||
		intent.Assignment.PredecessorRevision <= 0 || !sandboxNodeID(intent.Assignment.PredecessorOperation) ||
		intent.Assignment.Takeover != nil || !intent.Reporter.Valid() ||
		intent.Reporter.TenantID != scope.TenantID || intent.Reporter.NodeID != scope.NodeID ||
		digestBytes(intent.Assignment.Projection) != a.ProjectedArtifactDigest {
		return empty, domain.ErrPFContinuationInactive
	}
	return intent, nil
}

func (s *Store) pinPFContinuationPublications(ctx context.Context, p pinnedPFContinuation) (pinnedRoutedRelease, routedDependencyChecks, error) {
	var empty pinnedRoutedRelease
	a := p.intent.Assignment.Assignment
	r, local := a.Release, a.PFContinuation.LocalRelease
	mesh, err := s.pinRoutedRelease(ctx, stagedReleaseKeys(s.root, a.Scope.TenantID, r), r.Revision, r.InputGeneration,
		a.Scope.TenantID, r.ResourceID, r.WorkID, r.PlanHash, r.ArtifactDigest)
	if err != nil {
		return empty, routedDependencyChecks{}, domain.ErrPFRetainedMeshChanged
	}
	published, err := s.pinRoutedRelease(ctx, stagedReleaseKeys(s.root, a.Scope.TenantID, local), local.Revision, local.InputGeneration,
		a.Scope.TenantID, local.ResourceID, local.WorkID, local.PlanHash, local.ArtifactDigest)
	if err != nil {
		return empty, routedDependencyChecks{}, domain.ErrPFContinuationInactive
	}
	artifact, err := compiler.VerifyPFContinuationLocalRelease(published.raw, a.Scope.TenantID, local.ResourceID, local.PlanHash)
	if err != nil || artifact.Scope != a.Scope || artifact.Mesh != r || artifact.PredecessorDigest != a.PredecessorDigest ||
		artifact.Revision != local.Revision || artifact.InputGeneration != local.InputGeneration {
		return empty, routedDependencyChecks{}, domain.ErrPFContinuationInactive
	}
	raw, err := json.Marshal(artifact.Projection)
	if err != nil || !bytes.Equal(raw, p.intent.Assignment.Projection) {
		return empty, routedDependencyChecks{}, domain.ErrPFContinuationInactive
	}
	checks := p.checks
	checks.conditions = append(checks.conditions, mesh.conditions...)
	checks.conditions = append(checks.conditions, published.conditions...)
	return mesh, checks, nil
}

// The shared-publication coordinator routes only the PF scope carrying an
// atomic local intent through the scoped continuation.
func (s *Store) reconcilePFContinuation(ctx context.Context, target routedDeploymentTarget, activation compiler.StagedRouteStep,
) (handled, confirmed bool, wakeKeys []string, err error) {
	if activation.Scope.Platform != compiler.RoutePlatformOPNsense {
		return false, false, nil, nil
	}
	scope := activation.Identity(target.work.TenantID).Scope
	pinned, err := s.readPFContinuationIntent(ctx, scope)
	if err != nil {
		return true, false, nil, err
	}
	intent := pinned.intent.Assignment
	a := intent.Assignment
	if a == (domain.RouteStageAssignment{}) || a.Release.WorkID != target.work.WorkID {
		return false, false, nil, nil
	}
	for _, stage := range target.stagedScopes {
		id := stage.Identity(a.Scope.TenantID)
		if id.Stage != domain.ActivateIngress || id.Platform != string(compiler.RoutePlatformOpenWrt) || id.Scope == scope {
			continue
		}
		key := routeStageAssignmentKey(s.root, id.Scope)
		view, err := s.txn(ctx).Then(clientv3.OpGet(key)).Commit()
		if err != nil {
			continue
		}
		rows, err := transactionReads(view.Responses, 1)
		if err != nil {
			continue
		}
		peer, err := s.readStagedRouteAssignment(rows[0], id.Scope)
		if err == nil && peer.Assignment.Release == a.Release && peer.Assignment.Platform == id.Platform {
			fence := peer.Assignment.Fence
			wakeKeys = append(wakeKeys, routeStageReadyKey(s.root, id, fence), routeStageObservationKey(s.root, id, fence))
		}
	}
	if err := s.assignPFContinuation(ctx, pinned); err != nil {
		s.projectPFContinuationWaiting(ctx, pinned, err)
		return true, false, wakeKeys, err
	}
	for _, stage := range []domain.NativeStage{domain.PrepareEgress, domain.PrepareReturn, domain.ProtectIngress, domain.ActivateIngress} {
		artifact, step, err := compiler.VerifyAssignedStagedRouteOperation(intent.Projection, a, stage)
		if err != nil {
			return true, false, nil, err
		}
		id := step.Local.Identity(scope.TenantID)
		wakeKeys = append(wakeKeys, routeStageReadyKey(s.root, id, a.Fence), routeStageObservationKey(s.root, id, a.Fence))
		ready, stageErr := s.reconcileRouteStage(ctx, a, id, canRearmPFProtection(artifact, a))
		if stageErr != nil {
			s.projectPFContinuationWaiting(ctx, pinned, stageErr)
		}
		if stage == domain.ActivateIngress {
			return true, ready, wakeKeys, stageErr
		}
	}
	return true, false, wakeKeys, nil
}

func (s *Store) assignPFContinuation(ctx context.Context, pinned pinnedPFContinuation) error {
	intent := pinned.intent.Assignment
	a := intent.Assignment
	scope, key := a.Scope, routeStageAssignmentKey(s.root, a.Scope)
	history := routeStageAssignmentHistory(s.root, a)
	_, pins, err := s.pinPFContinuationPublications(ctx, pinned)
	if err != nil {
		return err
	}
	view, err := s.txn(ctx).If(pins.conditions...).Then(clientv3.OpGet(key), clientv3.OpGet(history)).Commit()
	if err != nil || !view.Succeeded {
		return domain.ErrPFContinuationInactive
	}
	rows, err := transactionReads(view.Responses, 2)
	if err != nil {
		return err
	}
	if rows[1] != nil {
		record, err := s.readStagedRouteAssignment(rows[0], scope)
		if err == nil && record.Assignment == a && stagedAssignmentMatchesHistory(rows[0], rows[1]) {
			return nil
		}
		return domain.ErrPFContinuationInactive
	}
	basis, err := s.readPFContinuationBasis(ctx, scope)
	if err != nil {
		return err
	}
	if basis.watermark.ModRevision != intent.PredecessorRevision || basis.preflight.Predecessor.Receipt.Permit.OperationID != intent.PredecessorOperation ||
		basis.assignment.Assignment.Fence+1 != a.Fence {
		return domain.ErrPFContinuationInactive
	}
	capability, capPins, err := s.pinPFContinuationCapability(ctx, scope, pinned.intent.Reporter)
	if err != nil {
		return err
	}
	basis.evidence.Capability = capability
	var planned compiler.PFContinuationProjection
	if json.Unmarshal(intent.Projection, &planned) != nil {
		return domain.ErrPFRetainedMeshChanged
	}
	if _, err := compiler.CompilePFContinuation(basis.publication.raw, planned, a, basis.evidence, time.Now()); err != nil {
		return err
	}
	checks := pins
	checks.add(basis.checks)
	checks.conditions = append(checks.conditions, capPins...)
	checks.conditions = append(checks.conditions, recordCondition(key, rows[0]), recordCondition(history, nil))
	data, err := json.Marshal(intent)
	if err != nil || !checks.fresh() {
		return domain.ErrPFContinuationInactive
	}
	conditions, err := compactGuardComparisons(checks.conditions)
	if err != nil {
		return err
	}
	result, err := s.txn(ctx).If(conditions...).Then(clientv3.OpPut(key, string(data)), clientv3.OpPut(history, string(data))).Commit()
	if err != nil || !result.Succeeded {
		return domain.ErrPFContinuationInactive
	}
	return nil
}

func (s *Store) projectPFContinuationWaiting(ctx context.Context, pinned pinnedPFContinuation, cause error) {
	var reason domain.PFContinuationReason
	if !errors.As(cause, &reason) || domain.PFContinuationMessage(reason) == "" {
		return
	}
	a := pinned.intent.Assignment.Assignment
	_, op, err := compiler.VerifyAssignedStagedRouteOperation(pinned.intent.Assignment.Projection, a, domain.ActivateIngress)
	if err != nil {
		return
	}
	key := routeStageWaitingKey(s.root, op.Local.Identity(a.Scope.TenantID), a.Fence)
	// The exact currently published local intent owns the waiting marker.
	read, err := s.txn(ctx).If(pinned.checks.conditions...).Then(clientv3.OpGet(key)).Commit()
	if err != nil || !read.Succeeded {
		return
	}
	rows, err := transactionReads(read.Responses, 1)
	if err != nil || rows[0] != nil && string(rows[0].Value) == string(reason) {
		return
	}
	guards := append(pinned.checks.conditions, recordCondition(key, rows[0]))
	_, _ = s.txn(ctx).If(guards...).Then(clientv3.OpPut(key, string(reason))).Commit()
}

// pinPFContinuationExecution keeps the exact published local intent and the
// retained peer activations live while the PF-only stages can change state.
func (s *Store) pinPFContinuationExecution(ctx context.Context, a domain.RouteStageAssignment) (routedDependencyChecks, error) {
	var empty routedDependencyChecks
	intent, err := s.readPFContinuationIntent(ctx, a.Scope)
	if err != nil || intent.intent.Assignment.Assignment != a {
		return empty, domain.ErrPFContinuationInactive
	}
	mesh, checks, err := s.pinPFContinuationPublications(ctx, intent)
	if err != nil {
		return empty, err
	}
	_, capPins, err := s.pinPFContinuationCapability(ctx, a.Scope, intent.intent.Reporter)
	if err != nil {
		return empty, err
	}
	checks.conditions = append(checks.conditions, capPins...)
	steps, err := compiler.StagedRouteReleaseActivations(mesh.raw, a.Scope.TenantID, a.Release.PlanHash)
	if err != nil {
		return empty, domain.ErrPFRetainedMeshChanged
	}
	var peers []compiler.RetainedStageActivation
	openWrtSampleMissing := false
	for _, step := range steps {
		id := step.Identity(a.Scope.TenantID)
		if id.Scope == a.Scope {
			continue
		}
		if id.Platform == string(compiler.RoutePlatformOpenWrt) {
			checks.requiresOpenWrtPeerRefresh = true
		}
		peer, pins, err := s.readRetainedStageActivation(ctx, a.Release, id)
		if err != nil {
			return checks, domain.ErrPFRetainedPeerNotReady
		}
		if id.Platform == string(compiler.RoutePlatformOpenWrt) {
			if peer.Observation == nil {
				openWrtSampleMissing = true
			} else if revision := pins.latestStageReportRevision; checks.peerActivationReportRevision == 0 ||
				revision < checks.peerActivationReportRevision {
				checks.peerActivationReportRevision = revision
				checks.peerActivationObservedAt, _ = time.Parse(time.RFC3339Nano, peer.Observation.Observation.ObservedAt)
			}
		}
		peers = append(peers, peer)
		checks.add(pins)
	}
	if openWrtSampleMissing {
		checks.peerActivationReportRevision = 0
		checks.peerActivationObservedAt = time.Time{}
	}
	if err := compiler.VerifyPFContinuationRetainedPeers(mesh.raw, a, peers, time.Now()); err != nil {
		return checks, err
	}
	return checks, nil
}

// Scoped PF protection has exactly one consuming stage. An expired old
// activation can be retried, but an issued or recorded current attempt must
// not be displaced while it can still publish its result. A claimed
// activation also keeps its original hold while a signed failure is in flight.
func (s *Store) pinPFContinuationProtectionConsumer(ctx context.Context, permit domain.RouteStagePermit,
	projection []byte, now time.Time,
) (routedDependencyChecks, error) {
	var checks routedDependencyChecks
	a := permit.Assignment
	_, op, err := compiler.VerifyAssignedStagedRouteOperation(projection, a, domain.ActivateIngress)
	if err != nil {
		return checks, err
	}
	var preparations []compiler.StagedRouteStep
	for _, prerequisite := range op.Prerequisites {
		if prerequisite.Step.Stage != domain.ProtectIngress {
			preparations = append(preparations, prerequisite)
		}
	}
	_, prepared, err := s.pinRouteStagePrerequisites(ctx, a, preparations)
	if err != nil {
		return checks, err
	}
	target := op.Local.Identity(a.Scope.TenantID)
	permitKey := routeStagePermitKey(s.root, target)
	readyKey := routeStageReadyKey(s.root, target, a.Fence)
	failureKey := routeStageFailureKey(s.root, target, a.Fence)
	view, err := s.txn(ctx).Then(clientv3.OpGet(permitKey), clientv3.OpGet(readyKey), clientv3.OpGet(failureKey)).Commit()
	if err != nil {
		return checks, err
	}
	rows, err := transactionReads(view.Responses, 3)
	if err != nil || rows[1] != nil {
		return checks, ErrRoutedDependency
	}
	if rows[0] != nil {
		previous, valid := readRouteStageRecord(rows[0], s.writer.head)
		p := previous.Permit
		expiry, _ := time.Parse(time.RFC3339Nano, p.ExpiresAt)
		if !valid || p.Assignment == a && (p.Target != target || now.Before(expiry)) ||
			p.Assignment != a && !newerRouteStageAssignment(a, target, p) {
			return checks, ErrRoutedDependency
		}
		if p.Assignment == a {
			claim, err := s.pinPFActivationClaim(ctx, p)
			if err != nil || claim.recorded {
				return checks, ErrRoutedDependency
			}
			checks.conditions = append(checks.conditions, claim.condition)
		}
		if p.Assignment == a && rows[2] != nil {
			failure, signed := readRouteStageFailure(rows[2], s.writer.head)
			if !signed || failure.Receipt.Permit.Equal(p) {
				// Renewals inside the original hold are still allowed. A
				// failed current activation cannot start another hold.
				return checks, ErrRoutedDependency
			}
		}
	}
	checks.conditions = append(checks.conditions, recordCondition(permitKey, rows[0]), recordCondition(readyKey, nil), recordCondition(failureKey, rows[2]))
	checks.add(prepared)
	return checks, nil
}

const (
	maxPFContinuationProtectionWindow = 30 * time.Second
	// A withdrawing release keeps its 27s activation floor; 45s leaves the
	// same 18s scheduling headroom as an ordinary 18s activation in 36s.
	maxPFWithdrawalProtectionWindow = 45 * time.Second
	minPFContinuationReadyWindow    = 24 * time.Second
)

// The local hold has its own rollback cutoff. Admission still requires
// the exact newer peer sample and the original observation headroom.
func pfContinuationProtectionWindow(now time.Time, lifetime time.Duration, local, peer routedDependencyChecks, withdrawing bool) (time.Duration, error) {
	if local.localPreparationReadyRevision == 0 || local.localPreparationReadyAt.IsZero() ||
		local.expiresAt.IsZero() || !now.Before(local.expiresAt) {
		return 0, ErrRoutedDependency
	}
	if peer.peerActivationReportRevision > local.localPreparationReadyRevision &&
		!peer.peerActivationObservedAt.IsZero() && !peer.expiresAt.Before(now.Add(min(lifetime, minPFContinuationReadyWindow))) {
		if withdrawing {
			return min(lifetime, maxPFWithdrawalProtectionWindow), nil
		}
		return min(lifetime, maxPFContinuationProtectionWindow), nil
	}
	last := local.localPreparationReadyAt
	if peer.peerActivationObservedAt.After(last) {
		last = peer.peerActivationObservedAt
	}
	if now.Sub(last) >= 3*domain.EnrolledRouteStagePollInterval {
		return 0, domain.ErrPFPeerRefreshTimeout
	}
	return 0, domain.ErrPFRetainedPeerNotReady
}

// pinPFContinuationGuardConflict retains the public dependency guard for a
// completed local continuation. Missing or stale samples alone do not
// authorize a mutation: the exact signed peer conflict must be durable.
func (s *Store) pinPFContinuationGuardConflict(ctx context.Context, a domain.RouteStageAssignment,
	checks *routedDependencyChecks,
) (string, error) {
	intent, err := s.readPFContinuationIntent(ctx, a.Scope)
	if err != nil || intent.intent.Assignment.Assignment != a {
		return "", domain.ErrPFContinuationInactive
	}
	mesh, pins, err := s.pinPFContinuationPublications(ctx, intent)
	if err != nil {
		return "", err
	}
	steps, err := compiler.StagedRouteReleaseActivations(mesh.raw, a.Scope.TenantID, a.Release.PlanHash)
	if err != nil {
		return "", domain.ErrPFRetainedMeshChanged
	}
	var conflict string
	for _, step := range steps {
		id := step.Identity(a.Scope.TenantID)
		if id.Scope == a.Scope {
			continue
		}
		watermark := routeStageConfirmedKey(s.root, id.Scope)
		view, err := s.txn(ctx).Then(clientv3.OpGet(watermark)).Commit()
		if err != nil {
			return "", err
		}
		rows, err := transactionReads(view.Responses, 1)
		if err != nil {
			return "", err
		}
		peer, signed := readSignedRouteStage(rows[0], s.writer.head)
		p := peer.Receipt.Permit
		if !signed || p.Target != id || p.Assignment.Release != a.Release {
			return "", ErrRoutedDependency
		}
		state, err := s.pinRouteStageObservation(ctx, id, p.OperationID, false)
		if err != nil || !sameDurableAssignment(rows[0], state.confirmed) {
			return "", ErrRoutedDependency
		}
		pins.add(state.checks)
		if state.conflict != nil {
			_, valid := readRouteStageConflict(state.conflict, state.confirmed, peer, s.writer.head)
			if !valid {
				return "", domain.ErrRouteStageConflict
			}
			history, err := s.pinRouteStageConflictHistory(ctx, state.conflictKey, state.conflict)
			if err != nil {
				return "", err
			}
			pins.conditions = append(pins.conditions, history)
			if conflict == "" {
				conflict = digestBytes(state.conflict.Value)
			}
		}
	}
	checks.add(pins)
	return conflict, nil
}

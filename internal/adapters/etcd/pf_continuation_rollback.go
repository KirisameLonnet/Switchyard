package etcd

import (
	"context"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

type pfContinuationRollback struct {
	head        domain.RouteStageAssignment
	assignment  stagedRouteAssignment
	observation pinnedRouteStageObservation
	interrupted domain.RouteStagePermit
}

// An expired failed PF continuation keeps its assigned fence. Its predecessor
// remains the signed watermark, but only a new native readback can make it
// usable again. This proof grants observation, never execution.
func (s *Store) pinPFContinuationRollback(ctx context.Context, scope domain.NodeRecoveryScope) (pfContinuationRollback, error) {
	return s.pinPFContinuationRollbackState(ctx, scope, false)
}

// The interrupted path selects the same rollback witnesses before a failure
// exists. Only receipt recovery calls it; observation still requires failure.
func (s *Store) pinPFContinuationRollbackState(ctx context.Context, scope domain.NodeRecoveryScope,
	recoverFailure bool,
) (pfContinuationRollback, error) {
	var empty pfContinuationRollback
	headKey := routeStageAssignmentKey(s.root, scope)
	watermarkKey := routeStageConfirmedKey(s.root, scope)
	activeScope := pfScopeNotRetired(s.root, scope)
	view, err := s.txn(ctx).If(activeScope).Then(clientv3.OpGet(headKey), clientv3.OpGet(watermarkKey)).Commit()
	if err != nil {
		return empty, err
	}
	if !view.Succeeded {
		return empty, domain.ErrPFContinuationScopeRetired
	}
	rows, err := transactionReads(view.Responses, 2)
	if err != nil {
		return empty, err
	}
	failed, err := s.readStagedRouteAssignment(rows[0], scope)
	a := failed.Assignment
	if err != nil || a.PFContinuation == (domain.PFRouteContinuation{}) {
		return empty, domain.ErrPFContinuationInactive
	}
	proof, signed := readSignedRouteStage(rows[1], s.writer.head)
	prior := proof.Receipt.Permit
	if !signed || prior.Assignment.Release != a.Release || prior.OperationID != failed.PredecessorOperation ||
		rows[1].ModRevision != failed.PredecessorRevision || !s.stagePredecessorMatches(ctx, a, rows[1]) {
		return empty, domain.ErrPFContinuationInactive
	}
	_, activation, err := compiler.VerifyAssignedStagedRouteOperation(failed.Projection, a, domain.ActivateIngress)
	if err != nil {
		return empty, err
	}
	_, protection, err := compiler.VerifyAssignedStagedRouteOperation(failed.Projection, a, domain.ProtectIngress)
	if err != nil {
		return empty, err
	}
	activateID, protectID := activation.Local.Identity(scope.TenantID), protection.Local.Identity(scope.TenantID)
	failedHistory := routeStageAssignmentHistory(s.root, a)
	prevHistory := routeStageAssignmentHistory(s.root, prior.Assignment)
	prevReceipt := routeStageReceiptKey(s.root, scope, prior.OperationID)
	prevOperation := routeStageOperationKey(s.root, scope, prior.OperationID)
	prevReady := routeStageReadyKey(s.root, prior.Target, prior.Assignment.Fence)
	prevSample := routeStageObservationKey(s.root, prior.Target, prior.Assignment.Fence)
	prevConflict := routeStageConflictKey(s.root, prior.Target, prior.Assignment.Fence)

	names := []string{
		routeStagePermitKey(s.root, activateID), routeStagePermitKey(s.root, protectID),
		routeStageFailureKey(s.root, activateID, a.Fence),
		routeStageReadyKey(s.root, activateID, a.Fence), routeStageReadyKey(s.root, protectID, a.Fence),
		failedHistory, prevHistory, prevReceipt, prevOperation, prevReady, prevSample, prevConflict,
	}
	checks := []clientv3.Cmp{activeScope, recordCondition(headKey, rows[0]), recordCondition(watermarkKey, rows[1])}
	view, err = s.txn(ctx).If(checks...).Then(routedDependencyReads(names)...).Commit()
	if err != nil || !view.Succeeded {
		return empty, domain.ErrPFContinuationInactive
	}
	witness, err := transactionReads(view.Responses, len(names))
	if err != nil {
		return empty, err
	}
	oldAssignment, err := s.readStagedRouteAssignment(witness[6], scope)
	issued, valid := readRouteStageRecord(witness[8], s.writer.head)
	if err != nil || oldAssignment.Assignment != prior.Assignment ||
		!immutableKV(witness[6]) || !immutableKV(witness[7]) || !immutableKV(witness[8]) ||
		!sameDurableAssignment(rows[1], witness[7]) || !sameDurableAssignment(rows[1], witness[9]) ||
		!valid || !issued.Permit.Equal(prior) || witness[7].ModRevision <= witness[8].ModRevision ||
		witness[8].ModRevision <= witness[6].ModRevision ||
		!stagedAssignmentMatchesHistory(rows[0], witness[5]) {
		return empty, domain.ErrPFContinuationInactive
	}
	failedPermit, valid := readRouteStageRecord(witness[0], s.writer.head)
	protected, validProtect := readRouteStageRecord(witness[1], s.writer.head)
	failure, signedFailure := readRouteStageFailure(witness[2], s.writer.head)
	protectProof, signedProtection := readSignedRouteStage(witness[4], s.writer.head)
	p, hold := failedPermit.Permit, protected.Permit
	pin, hasHold := p.LocalProtectionPin()
	if !valid || !validProtect || !signedProtection || witness[3] != nil ||
		p.Assignment != a || p.Target != activateID || hold.Assignment != a || hold.Target != protectID ||
		!hold.Equal(protectProof.Receipt.Permit) ||
		!hasHold || pin.Identity != protectID || pin.AssignmentFence != a.Fence || pin.AttemptFence != hold.AttemptFence ||
		pin.ReceiptDigest != digestBytes(witness[4].Value) || pin.ReadyRevision != witness[4].ModRevision {
		return empty, domain.ErrPFContinuationInactive
	}
	if recoverFailure {
		if witness[2] != nil || p.RecoveryFrom != "" {
			return empty, domain.ErrPFContinuationInactive
		}
		claim, err := s.pinPFActivationClaim(ctx, p)
		if err != nil {
			return empty, err
		}
		if !claim.recorded {
			return empty, domain.ErrPFContinuationInactive
		}
		checks = append(checks, claim.condition)
	} else if !signedFailure || !p.Equal(failure.Receipt.Permit) ||
		witness[2].ModRevision <= witness[0].ModRevision {
		return empty, domain.ErrPFContinuationInactive
	}
	protectExpiresAt, _ := time.Parse(time.RFC3339Nano, hold.ExpiresAt)
	activateExpiresAt, _ := time.Parse(time.RFC3339Nano, p.ExpiresAt)
	cutoff := protectExpiresAt
	if activateExpiresAt.After(cutoff) {
		cutoff = activateExpiresAt
	}
	if cutoff.IsZero() || time.Now().Before(cutoff) {
		return empty, domain.ErrPFContinuationInactive
	}
	failedOperation := routeStageOperationKey(s.root, scope, p.OperationID)
	protectOperation := routeStageOperationKey(s.root, scope, hold.OperationID)
	for i, name := range names {
		if name != prevSample {
			checks = append(checks, recordCondition(name, witness[i]))
		}
	}
	view, err = s.txn(ctx).If(checks...).Then(clientv3.OpGet(failedOperation), clientv3.OpGet(protectOperation)).Commit()
	if err != nil || !view.Succeeded {
		return empty, domain.ErrPFContinuationInactive
	}
	operations, err := transactionReads(view.Responses, 2)
	if err != nil || !immutableKV(operations[0]) || !immutableKV(operations[1]) ||
		!sameDurableAssignment(witness[0], operations[0]) || !sameDurableAssignment(witness[1], operations[1]) ||
		witness[4].ModRevision <= operations[1].ModRevision {
		return empty, domain.ErrPFContinuationInactive
	}
	checks = append(checks, recordCondition(failedOperation, operations[0]), recordCondition(protectOperation, operations[1]))
	state := pfContinuationRollback{head: a, assignment: oldAssignment, observation: pinnedRouteStageObservation{
		artifact: oldAssignment.Projection, proof: proof, key: prevSample, confirmed: witness[7],
		sample: witness[10], conflictKey: prevConflict, conflict: witness[11], notBefore: cutoff,
		checks: routedDependencyChecks{conditions: checks},
	}}
	if recoverFailure {
		state.interrupted = p
	}
	return state, nil
}

func (s *Store) pinClaimedRouteStageObservation(ctx context.Context, target domain.RouteStageIdentity,
	operationID string, requireDependencies bool,
) (pinnedRouteStageObservation, error) {
	state, err := s.pinRouteStageObservation(ctx, target, operationID, requireDependencies)
	if err == nil || target.Platform != string(compiler.RoutePlatformOPNsense) || target.Stage != domain.ActivateIngress {
		return state, err
	}
	rollback, err := s.pinPFContinuationRollback(ctx, target.Scope)
	proof := rollback.observation.proof.Receipt.Permit
	if err != nil || proof.Target != target || proof.OperationID != operationID {
		return pinnedRouteStageObservation{}, domain.ErrRouteStageObservation
	}
	return rollback.observation, nil
}

func (s *Store) readPFContinuationRollbackObservation(ctx context.Context, state pinnedRouteStageObservation,
) (compiler.RetainedStageActivation, routedDependencyChecks, error) {
	var empty compiler.RetainedStageActivation
	var missing routedDependencyChecks
	proof := state.proof
	permit := proof.Receipt.Permit
	sample, err := readRouteStageObservation(state.sample, state.confirmed, proof, s.writer.head)
	if err != nil || state.conflict != nil {
		return empty, missing, domain.ErrPFContinuationInactive
	}
	now := time.Now()
	at, _ := time.Parse(time.RFC3339Nano, sample.Observation.ObservedAt)
	horizon, fresh := routeStageFreshness(sample.Observation.ObservedAt, now)
	signer, allowed := s.writer.head.routedSigner(permit.Target.Scope)
	if !fresh || !allowed || at.Before(state.notBefore) {
		return empty, missing, domain.ErrPFContinuationInactive
	}
	guardKey := routeStageGuardChangeKey(s.root, permit.Target, permit.Assignment.Fence)
	checks := state.checks
	checks.conditions = append(checks.conditions, recordCondition(state.key, state.sample))
	view, err := s.txn(ctx).If(checks.conditions...).Then(clientv3.OpGet(guardKey)).Commit()
	if err != nil || !view.Succeeded {
		return empty, missing, domain.ErrPFContinuationInactive
	}
	rows, err := transactionReads(view.Responses, 1)
	if err != nil {
		return empty, missing, err
	}
	if rows[0] != nil {
		change, history, err := s.pinGuardChangeHistory(ctx, proof, rows[0])
		if err != nil || change.Action != "resume" || sample.Observation.GuardChangeFence != change.Fence ||
			sample.Observation.NativeGuardDigest == "" {
			return empty, missing, domain.ErrPFContinuationInactive
		}
		checks.conditions = append(checks.conditions, history)
	} else if sample.Observation.GuardChangeFence != 0 {
		return empty, missing, domain.ErrPFContinuationInactive
	}
	checks.conditions = append(checks.conditions, recordCondition(guardKey, rows[0]))
	checks.expiresAt = horizon
	return compiler.RetainedStageActivation{
		Ready: domain.RouteStagePin{Identity: permit.Target, AssignmentFence: permit.Assignment.Fence,
			AttemptFence: permit.AttemptFence, ReceiptDigest: digestBytes(state.confirmed.Value), ReadyRevision: state.confirmed.ModRevision},
		Receipt: proof, Observation: &sample, Signer: signer,
	}, checks, nil
}

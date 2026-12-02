//go:build freebsd

package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

func observeEffectiveOPNsenseGuard(ctx context.Context, journal *nodeJournal, stage opnsenseStageActivation, native opnsenseJournalRecord,
	assignment OPNsenseAssignment, key ed25519.PrivateKey,
) (opnsense.RouteGuardReadback, opnsenseGuardRecord, bool, error) {
	var empty opnsense.RouteGuardReadback
	change, changed, err := readOPNsenseGuardChange(journal, stage, native, key)
	if err != nil {
		return empty, change, changed, err
	}
	held := changed && change.Intent.Change.Action == "protect"
	if changed && change.Result == nil {
		return empty, change, changed, ErrOPNsenseNode
	}
	observed, err := opnsense.ObserveRouteGuard(ctx, assignment.Rules, assignment.Ingress, held)
	if err != nil {
		return empty, change, changed, err
	}
	if !changed && observed.PFDigest != native.Result.RulesDigest || changed && observed != change.Result.Native {
		return empty, change, changed, ErrOPNsenseNode
	}
	if held {
		if n, err := opnsense.CheckGatewayStates(ctx, assignment.Rules); err != nil || n != 0 {
			return empty, change, changed, errors.Join(opnsense.ErrGatewayStates, err)
		}
	}
	return observed, change, changed, nil
}

// ObserveOPNsenseRouteGuard measures only local ingress enforcement. Its
// freshness does not depend on the downstream path being ready, so explicit
// resume can obtain fresh local protection without a dependency cycle.
func ObserveOPNsenseRouteGuard(ctx context.Context, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error),
) (domain.SignedRouteStageGuardObservation, error) {
	var empty domain.SignedRouteStageGuardObservation
	pin, found := permit.LocalProtectionPin()
	if ctx == nil || authorize == nil || !found || !validOPNsenseStageActivation(permit) || len(key) != ed25519.PrivateKeySize {
		return empty, domain.ErrRouteStageObservation
	}
	journal, err := openRouteNodeJournal(opnsense.GatewayJournalDirectory, permit.Assignment, key)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	policy, err := readOPNsensePolicy(journal)
	if err != nil {
		return empty, err
	}
	if policy.Stage != nil && policy.Stage.Activation != nil && policy.Stage.Activation.Receipt.Permit.Target == permit.Target {
		return observePreparedPFGuardReceipt(ctx, journal, policy, permit, key, authorize)
	}
	stage, native, err := readOPNsenseGuardActivation(journal, permit, key)
	if err != nil {
		return empty, err
	}
	hold, found, err := readOnlyStageJournal(journal, routeStageJournalFile("route-protect-", pin.Identity.StepID, pin.AssignmentFence), permit.Target.Scope, key)
	if err != nil || !found || !routeStageReceiptMatchesPin(hold.Proof, permit.Assignment, pin) {
		return empty, errors.Join(ErrJournal, err)
	}
	projection, err := authorize(ctx, *stage.Proof)
	if err != nil {
		return empty, err
	}
	assignment, err := opnsenseGuardAssignment(stage, native, projection)
	if err != nil {
		return empty, err
	}
	change, changed, err := readOPNsenseGuardChange(journal, stage, native, key)
	var observed opnsense.RouteGuardReadback
	if err == nil && changed && change.Result == nil {
		// A saved resume model with the old protected PF is still a valid
		// local guard. Keep measuring it so the pending transaction can
		// renew authorization after its original permit expires.
		var transition opnsense.RouteGuardTransition
		transition, err = opnsense.ObserveRouteGuardTransition(ctx, assignment.Rules, assignment.Ingress)
		observed = transition.Native
		if err == nil && (observed.ModelDigest != change.Intent.Before.ModelDigest || observed.UnmanagedDigest != change.Intent.Before.UnmanagedDigest ||
			observed.Protected == change.Intent.Before.Protected && observed != change.Intent.Before) {
			err = ErrOPNsenseNode
		}
		if err == nil && observed.Protected {
			if n, stateErr := opnsense.CheckGatewayStates(ctx, assignment.Rules); stateErr != nil || n != 0 {
				err = errors.Join(opnsense.ErrGatewayStates, stateErr)
			}
		}
	} else if err == nil {
		observed, _, _, err = observeEffectiveOPNsenseGuard(ctx, journal, stage, native, assignment, key)
	}
	if err != nil {
		return empty, err
	}
	current, err := authorize(ctx, *stage.Proof)
	if err != nil || !bytes.Equal(current, projection) {
		return empty, errors.Join(domain.ErrRouteStageObservation, err)
	}
	digest, err := stage.Proof.Digest()
	sample := domain.RouteStageGuardObservation{SchemaVersion: domain.RouteStageGuardObservationVersion,
		Protection: pin.Identity, ProtectionDigest: pin.ReceiptDigest, Activation: permit.Target, ActivationOperationID: permit.OperationID,
		ActivationDigest: digest, ForwardingDigest: observed.PFDigest, ClassificationDigest: observed.ModelDigest, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	if err != nil || !sample.Matches(hold.Proof, *stage.Proof, pin) {
		return empty, domain.ErrRouteStageObservation
	}
	return domain.SignRouteStageGuardObservation(sample, key)
}

func refreshChangedOPNsenseGuard(ctx context.Context, journal *nodeJournal, stage opnsenseStageActivation, native opnsenseJournalRecord,
	assignment OPNsenseAssignment, management opnsense.ManagementPath, key ed25519.PrivateKey, verify func() error,
) (domain.SignedRouteStageObservation, bool, error) {
	var empty domain.SignedRouteStageObservation
	_, changed, err := readOPNsenseGuardChange(journal, stage, native, key)
	if err != nil || !changed {
		return empty, changed, err
	}
	_, change, changed, err := observeEffectiveOPNsenseGuard(ctx, journal, stage, native, assignment, key)
	if !changed {
		return empty, false, err
	}
	if err != nil {
		return empty, true, err
	}
	if err := verify(); err != nil {
		return empty, true, err
	}
	if change.Result.Native.Protected {
		digest, err := digestOPNsenseStageValue(change.Result.Native)
		if err != nil {
			return empty, true, err
		}
		return empty, true, signRouteStageConflict(*stage.Proof, domain.RoutedConflictDependency, digest, time.Now().UTC(), key)
	}
	if err := opnsense.CheckGatewayPaths(ctx, assignment.Rules, true, assignment.ReturnRoutes); err != nil {
		return empty, true, err
	}
	path, err := opnsense.ObserveManagementPath(ctx, management, assignment.DataDevices)
	if err != nil || path != native.Path {
		return empty, true, opnsense.ErrManagementPath
	}
	if err := verify(); err != nil {
		return empty, true, err
	}
	digest, err := stage.Proof.Digest()
	p := stage.Permit
	sample := domain.RouteStageObservation{SchemaVersion: domain.RouteStageObservationVersion, Target: p.Target, OperationID: p.OperationID,
		ReceiptDigest: digest, ObservationDigest: stage.Proof.Receipt.ObservationDigest, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano),
		GuardChangeFence: change.Intent.Change.Fence, NativeGuardDigest: change.Result.Native.PFDigest}
	if err != nil || !sample.Matches(*stage.Proof) {
		return empty, true, domain.ErrRouteStageObservation
	}
	signed, err := domain.SignRouteStageObservation(sample, key)
	return signed, true, err
}

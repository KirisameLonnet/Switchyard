//go:build linux

package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

// ObserveLinuxRouteGuard measures enforcement in the already activated
// chains. Egress and return health are evaluated by their independent stages.
func (e RoutedExecutor) ObserveLinuxRouteGuard(ctx context.Context, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error),
) (domain.SignedRouteStageGuardObservation, error) {
	var empty domain.SignedRouteStageGuardObservation
	pin, found := permit.LocalProtectionPin()
	if ctx == nil || authorize == nil || !found || !e.acceptsLinuxActivation(permit, key) {
		return empty, domain.ErrRouteStageObservation
	}
	journal, err := openRouteNodeJournal(e.JournalDirectory, permit.Assignment, key)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	record, exists, artifact, err := e.readLinuxActivation(journal, linuxActivationFile(permit), permit, key)
	if err != nil || !exists || record.Receipt == nil {
		return empty, errors.Join(domain.ErrRouteStageObservation, err)
	}
	hold, exists, err := e.readLinuxProtection(journal, routeStageJournalFile("route-protect-", pin.Identity.StepID, pin.AssignmentFence), permit.Target.Scope, key)
	if err != nil || !exists || hold.Proof == nil || !routeStageReceiptMatchesPin(*hold.Proof, permit.Assignment, pin) ||
		hold.Attempt.BatchID != record.Intent.HoldID || hold.guardDigest() != record.Intent.HoldDigest ||
		record.Intent.Replacement != nil && hold.preroutingDigest() != record.Intent.HoldPreroutingDigest {
		return empty, errors.Join(domain.ErrRouteStageObservation, err)
	}
	checkAuthority := func() error {
		raw, err := authorize(ctx, *record.Receipt)
		if err != nil || !bytes.Equal(raw, record.Intent.Projection) {
			return errors.Join(domain.ErrRouteStageObservation, err)
		}
		return nil
	}
	if err := checkAuthority(); err != nil {
		return empty, err
	}
	native, expected, _, err := e.effectiveLinuxRouteGuard(ctx, journal, record, artifact.Linux.EffectiveProgram(), key)
	if err != nil || !expected.matches(native) {
		return empty, errors.Join(ErrRoutedActivationUncertain, err)
	}
	at := time.Now().UTC()
	if err := checkAuthority(); err != nil {
		return empty, err
	}
	if err := linuxnft.ConfirmRoutedGeneration(ctx, e.Leases, native.Generation); err != nil {
		return empty, err
	}
	digest, err := record.Receipt.Digest()
	sample := domain.RouteStageGuardObservation{SchemaVersion: domain.RouteStageGuardObservationVersion,
		Protection: pin.Identity, ProtectionDigest: pin.ReceiptDigest, Activation: permit.Target,
		ActivationOperationID: permit.OperationID, ActivationDigest: digest, ObservedAt: at.Format(time.RFC3339Nano),
		ForwardingDigest: native.Forwarding.Digest, ClassificationDigest: native.Prerouting.Digest}
	if err != nil || !sample.Matches(*hold.Proof, *record.Receipt, pin) {
		return empty, domain.ErrRouteStageObservation
	}
	return domain.SignRouteStageGuardObservation(sample, key)
}

//go:build linux

package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

// RecoverExpiredLinuxActivation only runs the inverse embedded in the
// latest locally signed activation. The control plane is unnecessary for
// restoring an expired batch which has never produced an installation receipt.
func (e RoutedExecutor) RecoverExpiredLinuxActivation(ctx context.Context, scope domain.NodeRecoveryScope, key ed25519.PrivateKey) (bool, error) {
	if ctx == nil || len(key) != ed25519.PrivateKeySize || !e.stagedRouteLeasesMatch(scope) {
		return false, domain.ErrRouteStagePermit
	}
	stage := compiler.StagedRouteStepID(compiler.StagedRouteScope{
		RouteScope: compiler.RouteScope{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID}, Platform: compiler.RoutePlatformLinux,
	}, domain.ActivateIngress)
	if stage == "" {
		return false, domain.ErrRouteStagePermit
	}
	journal, err := openNodeJournalRaw(e.JournalDirectory)
	if err != nil {
		return false, err
	}
	defer journal.close()
	if _, _, err := readRouteAuthorityFence(journal, key); err != nil {
		return false, err
	}
	file := linuxActivationFileForStep(stage)
	cursor, current, err := readLinuxStageCursor(journal, key)
	if err != nil || current && cursor.Assignment.Scope != scope {
		return false, errors.Join(ErrJournal, err)
	}
	if current {
		file = routeStageJournalFile("route-activate-", stage, cursor.Assignment.Fence)
	}
	var pending linuxActivationRecord
	found, err := journal.readRecord(file, routeStageJournalLimit, &pending)
	if err != nil || !found {
		return false, err
	}
	permit := pending.Intent.Permit
	if permit.Target.Scope != scope || permit.Target.StepID != stage || !e.acceptsLinuxActivation(permit, key) ||
		current && permit.Assignment != cursor.Assignment {
		return false, ErrJournal
	}
	record, exists, artifact, err := e.readLinuxActivation(journal, file, permit, key)
	if err != nil || !exists {
		return false, errors.Join(ErrJournal, err)
	}
	if record.Receipt != nil || record.RetirementStarted {
		return false, nil
	}
	if err := checkRouteAuthorityFence(journal, permit.Assignment, key); err != nil {
		return false, err
	}
	if record.Compensated {
		return false, e.recordRecoveredLinuxProtection(ctx, journal, record, artifact, key)
	}
	expiry, _ := time.Parse(time.RFC3339Nano, permit.ExpiresAt)
	if !record.Restoring && time.Now().Before(expiry) {
		return false, nil
	}
	err = e.compensateLinuxActivation(ctx, journal, file, &record, artifact, key)
	if errors.Is(err, ErrRoutedActivationCompensated) {
		return true, e.recordRecoveredLinuxProtection(ctx, journal, record, artifact, key)
	}
	return false, err
}

func (e RoutedExecutor) recordRecoveredLinuxProtection(ctx context.Context, journal *nodeJournal,
	record linuxActivationRecord, artifact compiler.StagedRouteNodeArtifact, key ed25519.PrivateKey,
) error {
	permit := record.Intent.Permit
	pin, exists := permit.LocalProtectionPin()
	file := routeStageJournalFile("route-protect-", pin.Identity.StepID, pin.AssignmentFence)
	hold, found, err := e.readLinuxProtection(journal, file, permit.Target.Scope, key)
	if err != nil || !exists || !found || hold.Proof == nil || !record.Compensated ||
		!routeStageReceiptMatchesPin(*hold.Proof, permit.Assignment, pin) || hold.Attempt.BatchID != record.Intent.HoldID {
		return errors.Join(ErrRoutedActivationUncertain, err)
	}
	native, err := e.observeLinuxActivationHold(ctx, record.Intent, artifact.Linux.Program)
	if err != nil || !native.Prerouting.Installed || !native.Forwarding.Installed ||
		hold.Attempt.Replacement == nil && native.Prerouting.Digest != hold.Attempt.PreroutingBase {
		return errors.Join(ErrRoutedActivationUncertain, err)
	}
	if hold.Recovered != nil {
		if native.Forwarding.Digest != hold.guardDigest() || native.Prerouting.Digest != hold.preroutingDigest() {
			return ErrRoutedActivationUncertain
		}
		return nil
	}
	digest, err := hold.Proof.Digest()
	if err != nil {
		return err
	}
	restored := linuxRecoveredProtection{ReceiptDigest: digest, GuardDigest: native.Forwarding.Digest}
	if hold.Attempt.Replacement != nil {
		restored.ClassifierDigest = native.Prerouting.Digest
	}
	payload, err := restored.payload()
	if err != nil {
		return err
	}
	if err := linuxnft.ConfirmRoutedGeneration(ctx, e.Leases, native.Generation); err != nil {
		return err
	}
	restored.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, payload))
	hold.Recovered = &restored
	return journal.writeRecord(file, routeStageJournalLimit, hold)
}

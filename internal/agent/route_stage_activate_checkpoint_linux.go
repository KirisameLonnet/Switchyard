//go:build linux

package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
	"switchyard/internal/platform/linuxroute"
)

func (e RoutedExecutor) pinnedLinuxActivationPreparations(journal *nodeJournal, permit domain.RouteStagePermit, key ed25519.PrivateKey,
) (linuxProtectionCheckpoint, string, string, error) {
	var hold linuxProtectionCheckpoint
	var egress, back string
	for _, pin := range permit.Prerequisites {
		if pin.Identity.Scope != permit.Target.Scope {
			continue
		}
		stage := pin.Identity.Stage
		if stage == domain.ProtectIngress {
			var err error
			var found bool
			hold, found, err = e.readLinuxProtection(journal, routeStageJournalFile("route-protect-", pin.Identity.StepID, pin.AssignmentFence), permit.Target.Scope, key)
			if err != nil || !found || hold.Proof == nil || !routeStageReceiptMatchesPin(*hold.Proof, permit.Assignment, pin) {
				return linuxProtectionCheckpoint{}, "", "", errors.Join(domain.ErrRouteStagePermit, err)
			}
			continue
		}
		if stage != domain.PrepareEgress && stage != domain.PrepareReturn {
			return linuxProtectionCheckpoint{}, "", "", domain.ErrRouteStagePermit
		}
		format, ok := readOnlyStageFormat(stage)
		if !ok {
			return linuxProtectionCheckpoint{}, "", "", domain.ErrRouteStagePermit
		}
		record, found, err := readOnlyStageJournal(journal, routeStageJournalFile(format.filePrefix, pin.Identity.StepID, pin.AssignmentFence), permit.Target.Scope, key)
		if err != nil || !found || !routeStageReceiptMatchesPin(record.Proof, permit.Assignment, pin) {
			return linuxProtectionCheckpoint{}, "", "", errors.Join(domain.ErrRouteStagePermit, err)
		}
		if stage == domain.PrepareEgress {
			egress = record.Proof.Receipt.ObservationDigest
		} else {
			back = record.Proof.Receipt.ObservationDigest
		}
	}
	if hold.Proof == nil || egress == "" || back == "" {
		return linuxProtectionCheckpoint{}, "", "", domain.ErrRouteStagePermit
	}
	return hold, egress, back, nil
}

func (e RoutedExecutor) readLinuxActivationAttempt(ctx context.Context, journal *nodeJournal, file string, permit domain.RouteStagePermit,
	key ed25519.PrivateKey,
) (linuxActivationRecord, bool, compiler.StagedRouteNodeArtifact, error) {
	var pending, empty linuxActivationRecord
	var absent compiler.StagedRouteNodeArtifact
	found, err := journal.readRecord(file, routeStageJournalLimit, &pending)
	if err != nil || !found {
		return empty, false, absent, err
	}
	previous := pending.Intent.Permit
	if previous.Equal(permit) {
		return e.readLinuxActivation(journal, file, permit, key)
	}
	expiry, err := time.Parse(time.RFC3339Nano, previous.ExpiresAt)
	if err != nil || time.Now().Before(expiry) || pending.Receipt != nil && !pending.RetirementStarted ||
		!e.acceptsLinuxActivation(previous, key) || previous.Target != permit.Target || previous.Assignment != permit.Assignment ||
		previous.AttemptFence >= permit.AttemptFence || previous.OperationID == permit.OperationID {
		return empty, false, absent, domain.ErrRouteStagePermit
	}
	record, present, artifact, err := e.readLinuxActivation(journal, file, previous, key)
	if err != nil || !present {
		return empty, false, absent, errors.Join(ErrJournal, err)
	}
	if record.RetirementStarted {
		active, err := e.observeLinuxActivation(ctx, record.Intent, artifact.Linux.EffectiveProgram())
		if err != nil || !active.Prerouting.Installed || !active.Forwarding.Installed {
			return empty, false, absent, errors.Join(ErrRoutedActivationUncertain, err)
		}
		if record.Receipt != nil {
			if !record.Readback.matches(active) {
				return empty, false, absent, ErrRoutedActivationUncertain
			}
			if err := archiveLinuxStageActivation(journal, record); err != nil {
				return empty, false, absent, err
			}
			record.Receipt, record.Readback = nil, nil
		}
		record.Intent.Permit = permit
		raw, err := json.Marshal(record.Intent)
		if err != nil {
			return empty, false, absent, err
		}
		record.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))
		if err := journal.writeRecord(file, routeStageJournalLimit, record); err != nil {
			return empty, false, absent, err
		}
		return record, true, artifact, nil
	}
	held, err := e.observeLinuxActivationHold(ctx, record.Intent, artifact.Linux.Program)
	guardDigest := record.Intent.HoldDigest
	classifierDigest := artifact.Linux.Program.Prerouting.BaseDigest
	if record.Intent.Replacement != nil {
		classifierDigest = record.Intent.HoldPreroutingDigest
	}
	if record.Compensated {
		pin, exists := previous.LocalProtectionPin()
		hold, found, readErr := e.readLinuxProtection(journal, routeStageJournalFile("route-protect-", pin.Identity.StepID, pin.AssignmentFence), previous.Target.Scope, key)
		if !exists || readErr != nil || !found || hold.Proof == nil || hold.Recovered == nil ||
			!routeStageReceiptMatchesPin(*hold.Proof, previous.Assignment, pin) || hold.Attempt.BatchID != record.Intent.HoldID {
			return empty, false, absent, errors.Join(ErrRoutedActivationUncertain, readErr)
		}
		guardDigest = hold.guardDigest()
		classifierDigest = hold.preroutingDigest()
	}
	if err != nil || !held.Prerouting.Installed || !held.Forwarding.Installed ||
		held.Forwarding.Digest != guardDigest || held.Prerouting.Digest != classifierDigest {
		return empty, false, absent, errors.Join(ErrRoutedActivationUncertain, err)
	}
	// The expired attempt left exactly its original safe predecessor. Start
	// a new checkpoint only after verifying the new permit and its pins.
	return empty, false, absent, nil
}

func (e RoutedExecutor) readLinuxActivation(journal *nodeJournal, file string, permit domain.RouteStagePermit, key ed25519.PrivateKey,
) (linuxActivationRecord, bool, compiler.StagedRouteNodeArtifact, error) {
	var record, empty linuxActivationRecord
	var absent compiler.StagedRouteNodeArtifact
	found, err := journal.readRecord(file, routeStageJournalLimit, &record)
	if err != nil || !found {
		return empty, found, absent, err
	}
	intent := record.Intent
	if !intent.Permit.Equal(permit) {
		return empty, false, absent, domain.ErrRouteStagePermit
	}
	binding, err := routedDigest(e)
	raw, encodeErr := json.Marshal(intent)
	signature, signatureErr := base64.RawURLEncoding.Strict().DecodeString(record.Signature)
	if err != nil || encodeErr != nil || signatureErr != nil || !ed25519.Verify(key.Public().(ed25519.PublicKey), raw, signature) ||
		intent.Schema != linuxActivationSchema || intent.Binding != binding || intent.Before == 0 ||
		!validJournalDigest(intent.BatchID) || !validJournalDigest(intent.HoldID) || !validJournalDigest(intent.HoldDigest) ||
		!validJournalDigest(intent.EgressDigest) || !validJournalDigest(intent.ReturnDigest) ||
		(record.Receipt == nil) != (record.Readback == nil) || record.Compensated && !record.Restoring ||
		record.Restoring && record.Receipt != nil {
		return empty, false, absent, ErrJournal
	}
	if (intent.Replacement != nil) != (permit.Assignment.PredecessorDigest != "") ||
		intent.Replacement != nil && (!validJournalDigest(intent.HoldPreroutingDigest) || !intent.Replacement.valid(permit.Assignment, intent.HoldID, key)) ||
		intent.Replacement == nil && intent.HoldPreroutingDigest != "" {
		return empty, false, absent, ErrJournal
	}
	at, _ := time.Parse(time.RFC3339Nano, permit.IssuedAt)
	artifact, _, err := compiler.VerifyStagedRoutePermit(intent.Projection, permit, at)
	if err != nil || !e.activationArtifactMatches(artifact) {
		return empty, false, absent, ErrJournal
	}
	if record.RetirementStarted && (!artifact.Linux.RetireMesh || intent.Replacement == nil || record.Restoring) ||
		record.Readback != nil && (artifact.Linux.RetireMesh != record.RetirementStarted ||
			record.RetirementStarted != validJournalDigest(record.Readback.RetiredMesh)) {
		return empty, false, absent, ErrJournal
	}
	if (intent.DNS != nil) != (artifact.Linux.DNS != nil || intent.DNSWithdrawal) ||
		intent.DNSWithdrawal && (artifact.Linux.DNS != nil || intent.Replacement == nil) || intent.DNS != nil &&
		(!validJournalDigest(intent.DNS.ProfileSHA256) || !validJournalDigest(intent.DNS.BaseSHA256) ||
			!validJournalDigest(intent.DNS.BeforeSHA256) || !validJournalDigest(intent.DNS.CandidateSHA256)) {
		return empty, false, absent, ErrJournal
	}
	if record.Receipt != nil {
		checkpoint, observed, err := record.digests()
		signer := domain.NodeRecoverySigner{Scope: permit.Target.Scope,
			PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
		proof := record.Receipt
		if err != nil || proof.Verify(permit, signer) != nil || proof.Receipt.JournalDigest != checkpoint ||
			proof.Receipt.ObservationDigest != observed || proof.Receipt.ObservedAt != record.Readback.ObservedAt {
			return empty, false, absent, ErrJournal
		}
	}
	return record, true, artifact, nil
}

func (record linuxActivationRecord) digests() (string, string, error) {
	native := record.Readback
	intent := record.Intent
	if !validJournalDigest(native.GuardDigest) || !validJournalDigest(native.ClassifierDigest) ||
		intent.DNS == nil && native.DNSDigest != "" || intent.DNS != nil && native.DNSDigest != intent.DNS.CandidateSHA256 {
		return "", "", ErrJournal
	}
	checkpoint, err := routedDigest(struct {
		AttemptSignature string                  `json:"attemptSignature"`
		Readback         linuxActivationReadback `json:"readback"`
	}{record.Signature, *native})
	if err != nil {
		return "", "", err
	}
	observed, err := routedDigest(struct {
		Schema      string `json:"schemaVersion"`
		Program     string `json:"programSha256"`
		Batch       string `json:"batchId"`
		Guard       string `json:"forwardingSha256"`
		Classifier  string `json:"preroutingSha256"`
		Egress      string `json:"egressSha256"`
		Return      string `json:"returnSha256"`
		DNS         string `json:"dnsSha256,omitempty"`
		RetiredMesh string `json:"retiredMeshSha256,omitempty"`
	}{linuxActivationSchema, intent.Permit.Target.ProgramDigest, intent.BatchID, native.GuardDigest, native.ClassifierDigest,
		intent.EgressDigest, intent.ReturnDigest, native.DNSDigest, native.RetiredMesh})
	return checkpoint, observed, err
}

// RefreshLinuxRouteActivation remeasures a recorded result without renewing
// write authority. Native changes cannot re-establish activation readiness.
func (e RoutedExecutor) RefreshLinuxRouteActivation(ctx context.Context, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error),
) (domain.SignedRouteStageObservation, error) {
	var empty domain.SignedRouteStageObservation
	if ctx == nil || authorize == nil || !e.acceptsLinuxActivation(permit, key) {
		return empty, domain.ErrRouteStageObservation
	}
	journal, err := openRouteNodeJournal(e.JournalDirectory, permit.Assignment, key)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	return e.refreshLinuxRouteActivationLocked(ctx, journal, permit, key, authorize)
}

func (e RoutedExecutor) refreshLinuxRouteActivationLocked(ctx context.Context, journal *nodeJournal, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error),
) (domain.SignedRouteStageObservation, error) {
	var empty domain.SignedRouteStageObservation
	record, found, artifact, err := e.readLinuxActivation(journal, linuxActivationFile(permit), permit, key)
	if err != nil || !found || record.Receipt == nil {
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
	native, expected, held, err := e.effectiveLinuxRouteGuard(ctx, journal, record, artifact.Linux.EffectiveProgram(), key)
	reason := ""
	switch {
	case native.AttachmentConflict != "":
		reason = domain.RoutedConflictAttachment
	case err != nil:
		return empty, errors.Join(ErrRoutedActivationUncertain, err)
	case !expected.matches(native):
		reason = domain.RoutedConflictOwnedChain
	case held:
		reason = domain.RoutedConflictDependency
	}
	if reason != "" {
		observedAt := time.Now().UTC()
		if err := checkAuthority(); err != nil {
			return empty, err
		}
		if err := linuxnft.ConfirmRoutedGeneration(ctx, e.Leases, native.Generation); err != nil {
			return empty, err
		}
		digest, err := routedDigest(native)
		if err != nil {
			return empty, err
		}
		return empty, signRouteStageConflict(*record.Receipt, reason, digest, observedAt, key)
	}
	if err := e.verifyLinuxActivationPaths(ctx, artifact, record.Intent); err != nil {
		return empty, err
	}
	if artifact.Linux.RetireMesh {
		prior, digest, err := e.linuxMeshRetirement(journal, permit, key)
		if err != nil || digest != record.Readback.RetiredMesh ||
			compiler.LinuxRoutedProgramDigest(prior.Program) != artifact.Linux.Program.MeshRetirementOf {
			return empty, errors.Join(ErrJournal, err)
		}
		lease := e.Leases.Prerouting
		if err := linuxroute.VerifyRetiredMeshEgress(ctx, lease.Device, lease.Inode, prior.Program, prior.MeshEgress, *e.MeshRoutePool); err != nil {
			return empty, err
		}
	}
	var dns *linuxStageDNSChange
	if record.Intent.DNS != nil {
		dns, err = e.resolveLinuxStageDNS(journal, permit, artifact.Linux, key)
		if err != nil || dns == nil {
			return empty, errors.Join(linuxnft.ErrLinuxDNSBinding, err)
		}
		if err := dns.verify(ctx); err != nil {
			return empty, err
		}
	}
	at := time.Now().UTC()
	if err := checkAuthority(); err != nil {
		return empty, err
	}
	if err := linuxnft.ConfirmRoutedGeneration(ctx, e.Leases, native.Generation); err != nil {
		return empty, err
	}
	if err := dns.retire(ctx); err != nil {
		return empty, err
	}
	digest, err := record.Receipt.Digest()
	sample := domain.RouteStageObservation{SchemaVersion: domain.RouteStageObservationVersion,
		Target: permit.Target, OperationID: permit.OperationID, ReceiptDigest: digest, ObservedAt: at.Format(time.RFC3339Nano),
		ObservationDigest: record.Receipt.Receipt.ObservationDigest}
	change, changed, changeErr := readLinuxGuardChange(journal, record, key)
	if changeErr != nil {
		return empty, changeErr
	}
	if changed {
		if change.Result == nil || change.Intent.Change.Action != "resume" {
			return empty, domain.ErrRouteStageObservation
		}
		sample.GuardChangeFence = change.Intent.Change.Fence
		sample.NativeGuardDigest, changeErr = routedDigest([2]string{native.Forwarding.Digest, native.Prerouting.Digest})
		if changeErr != nil {
			return empty, changeErr
		}
	}
	if err != nil || !sample.Matches(*record.Receipt) {
		return empty, domain.ErrRouteStageObservation
	}
	return domain.SignRouteStageObservation(sample, key)
}

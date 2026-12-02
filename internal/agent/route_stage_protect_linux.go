//go:build linux

package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"golang.org/x/sys/unix"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

const linuxProtectionJournalSchema = "switchyard.linux-protect-ingress-checkpoint.v2"

type linuxProtectionAttempt struct {
	Schema           string                  `json:"schemaVersion"`
	Permit           domain.RouteStagePermit `json:"permit"`
	BindingDigest    string                  `json:"bindingSha256"`
	SignerDigest     string                  `json:"signerSha256"`
	BatchID          string                  `json:"batchId"`
	PreroutingBase   string                  `json:"preroutingBaseSha256"`
	ForwardingBase   string                  `json:"forwardingBaseSha256"`
	BeforeGeneration uint32                  `json:"beforeGeneration"`
	Replacement      *linuxStageReplacement  `json:"replacement,omitempty"`
}

type linuxProtectedIngress struct {
	GuardDigest string `json:"guardSha256"`
	ObservedAt  string `json:"observedAt"`
}

type linuxProtectionCheckpoint struct {
	Attempt          linuxProtectionAttempt          `json:"attempt"`
	AttemptSignature string                          `json:"attemptSignature,omitempty"`
	Protected        *linuxProtectedIngress          `json:"protected,omitempty"`
	Proof            *domain.SignedRouteStageReceipt `json:"proof,omitempty"`
	Recovered        *linuxRecoveredProtection       `json:"recovered,omitempty"`
}

// Recovery adds a new local measurement without changing the original receipt.
type linuxRecoveredProtection struct {
	ReceiptDigest    string `json:"receiptSha256"`
	GuardDigest      string `json:"guardSha256"`
	ClassifierDigest string `json:"classifierSha256,omitempty"`
	Signature        string `json:"signature"`
}

func (r linuxProtectionCheckpoint) guardDigest() string {
	if r.Recovered != nil {
		return r.Recovered.GuardDigest
	}
	return r.Protected.GuardDigest
}

func (r linuxRecoveredProtection) payload() ([]byte, error) {
	if r.ClassifierDigest != "" {
		return json.Marshal([4]string{"switchyard.linux-restored-protection.v2", r.ReceiptDigest, r.GuardDigest, r.ClassifierDigest})
	}
	return json.Marshal([3]string{"switchyard.linux-restored-protection.v1", r.ReceiptDigest, r.GuardDigest})
}

func (r linuxProtectionCheckpoint) preroutingDigest() string {
	if r.Recovered != nil && r.Recovered.ClassifierDigest != "" {
		return r.Recovered.ClassifierDigest
	}
	return r.Attempt.PreroutingBase
}

// ProtectLinuxRouteIngress installs the first source guard or the owned
// predecessor/target policy intersection, preserving the current classifier.
func (e RoutedExecutor) ProtectLinuxRouteIngress(ctx context.Context, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context) ([]byte, error),
) (domain.SignedRouteStageReceipt, error) {
	var empty domain.SignedRouteStageReceipt
	if ctx == nil || authorize == nil || !e.validLinuxProtectionPermit(permit, key) {
		return empty, domain.ErrRouteStagePermit
	}
	journal, err := openRouteNodeJournal(e.JournalDirectory, permit.Assignment, key)
	if err != nil {
		return empty, err
	}
	defer journal.close()

	file := linuxProtectionFile(permit)
	record, found, err := e.readLinuxProtection(journal, file, permit.Target.Scope, key)
	if err != nil {
		return empty, err
	}
	now := time.Now()
	expires, _ := time.Parse(time.RFC3339Nano, permit.ExpiresAt)
	replay := found && record.Attempt.Permit.Equal(permit)
	if replay && record.Proof != nil && !now.Before(expires) {
		// Only the receiver may acknowledge already recorded history.
		return *record.Proof, nil
	}
	if !permit.ValidAt(now) || found && !replay && !record.allowsRenewal(permit, now) {
		return empty, domain.ErrRouteStagePermit
	}

	raw, err := authorize(ctx)
	if err != nil {
		return empty, err
	}
	plan, err := e.authorizedLinuxProtection(raw, permit, now)
	if err != nil {
		return empty, err
	}
	program := plan.Program
	verify := func() error {
		return confirmLinuxProtectionAuthorization(ctx, permit, raw, authorize)
	}
	if !found {
		batch := make([]byte, sha256.Size)
		if _, err := rand.Read(batch); err != nil {
			return empty, err
		}
		record.Attempt, err = e.newLinuxProtectionAttempt(permit, key, program, hex.EncodeToString(batch))
		if err != nil {
			return empty, err
		}
		if permit.Assignment.PredecessorDigest != "" {
			record.Attempt.Replacement, err = e.newLinuxReplacement(ctx, journal, permit, plan, record.Attempt.BatchID, key)
			if err != nil {
				return empty, err
			}
			before := record.Attempt.Replacement.BeforeNative
			record.Attempt.PreroutingBase, record.Attempt.ForwardingBase = before.Prerouting.Digest, before.Forwarding.Digest
		}
	}
	native, err := e.observeLinuxProtection(ctx, permit, program, record.Attempt.BatchID, record.Attempt.Replacement)
	if err != nil {
		return empty, err
	}
	if found && record.Attempt.Replacement == nil &&
		(record.Attempt.PreroutingBase != program.Prerouting.BaseDigest || record.Attempt.ForwardingBase != program.Forwarding.BaseDigest) {
		return empty, ErrRoutedState
	}

	switch {
	case record.Protected != nil:
		if !native.Forwarding.Installed || native.Forwarding.Digest != record.guardDigest() || native.Prerouting.Digest != record.preroutingDigest() {
			return empty, ErrRoutedState
		}
	case native.Forwarding.Installed:
		if !found {
			return empty, ErrRoutedState
		}
	case native.Forwarding.Digest == record.Attempt.ForwardingBase:
		if found && native.Generation != record.Attempt.BeforeGeneration {
			// The old write may have been followed by an external return
			// to base. Local evidence cannot reconstruct that interval.
			return empty, ErrRoutedState
		}
		if record.Attempt.Replacement == nil {
			prepared, err := linuxnft.PrepareRoutedProtection(ctx, e.NFTPath, permit.Target.Scope.TenantID, e.Leases, program)
			if err != nil {
				return empty, err
			}
			if prepared.Generation != native.Generation {
				return empty, linuxnft.ErrDrift
			}
		}
		record.Attempt.Permit, record.Attempt.BeforeGeneration = permit, native.Generation
		if err := record.signAttempt(key); err != nil {
			return empty, err
		}
		if err := journal.writeRecord(file, routeStageJournalLimit, record); err != nil {
			return empty, err
		}
		if record.Attempt.Replacement != nil {
			if err := writeLinuxStageCursor(journal, permit, key); err != nil {
				return empty, err
			}
		}
		if err := verify(); err != nil {
			return empty, err
		}
		if replacement := record.Attempt.Replacement; replacement != nil {
			native, err = linuxnft.ReplaceRoutedStagePair(ctx, e.NFTPath, permit.Target.Scope.TenantID, e.Leases, replacement.Before, replacement.Hold, native, expires, true, false)
		} else {
			native, err = linuxnft.ActivateRoutedProtection(ctx, e.NFTPath, permit.Target.Scope.TenantID, e.Leases,
				program, native, expires, record.Attempt.BatchID)
		}
		if err != nil {
			return empty, errors.Join(ErrRoutedState, err)
		}
	default:
		return empty, ErrRoutedState
	}

	at := time.Now().UTC()
	if err := verify(); err != nil {
		return empty, err
	}
	if err := linuxnft.ConfirmRoutedGeneration(ctx, e.Leases, native.Generation); err != nil {
		return empty, err
	}
	if replay && record.Proof != nil {
		return *record.Proof, nil
	}
	if record.Proof != nil && record.Attempt.Replacement != nil {
		digest, _ := record.Proof.Digest()
		if err := writeStageArchive(journal, "route-protection-history-"+digest+".json", record); err != nil {
			return empty, err
		}
	}
	record.Attempt.Permit = permit
	if err := record.signAttempt(key); err != nil {
		return empty, err
	}
	record.Protected = &linuxProtectedIngress{GuardDigest: native.Forwarding.Digest, ObservedAt: at.Format(time.RFC3339Nano)}
	checkpointDigest, observedDigest, err := record.digests()
	if err != nil {
		return empty, err
	}
	proof, err := domain.SignRouteStageReceipt(domain.RouteStageReceipt{SchemaVersion: domain.RouteStageReceiptVersion,
		Permit: permit, ObservedAt: record.Protected.ObservedAt, ObservationDigest: observedDigest, JournalDigest: checkpointDigest}, key)
	if err != nil {
		return empty, err
	}
	record.Proof = &proof
	if err := journal.writeRecord(file, routeStageJournalLimit, record); err != nil {
		return empty, err
	}
	return proof, nil
}

// RefreshLinuxRouteProtection remeasures this assignment's recorded guard.
// A different classifier or guard cannot renew this checkpoint.
func (e RoutedExecutor) RefreshLinuxRouteProtection(ctx context.Context, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error),
) (domain.SignedRouteStageObservation, error) {
	var empty domain.SignedRouteStageObservation
	if ctx == nil || authorize == nil || !e.validLinuxProtectionPermit(permit, key) {
		return empty, domain.ErrRouteStageObservation
	}
	journal, err := openRouteNodeJournal(e.JournalDirectory, permit.Assignment, key)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	record, found, err := e.readLinuxProtection(journal, linuxProtectionFile(permit), permit.Target.Scope, key)
	if err != nil {
		return empty, err
	}
	if !found || record.Proof == nil || !record.Attempt.Permit.Equal(permit) {
		return empty, domain.ErrRouteStageObservation
	}
	raw, err := authorize(ctx, *record.Proof)
	if err != nil {
		return empty, err
	}
	original, _ := time.Parse(time.RFC3339Nano, record.Protected.ObservedAt)
	plan, err := e.authorizedLinuxProtection(raw, permit, original)
	if err != nil {
		return empty, err
	}
	native, err := e.observeLinuxProtection(ctx, permit, plan.Program, record.Attempt.BatchID, record.Attempt.Replacement)
	if err != nil || !native.Forwarding.Installed || native.Forwarding.Digest != record.guardDigest() || native.Prerouting.Digest != record.preroutingDigest() {
		return empty, errors.Join(ErrRoutedState, err)
	}
	at := time.Now().UTC()
	current, err := authorize(ctx, *record.Proof)
	if err != nil || !bytes.Equal(raw, current) {
		return empty, errors.Join(domain.ErrRouteStageObservation, err)
	}
	if err := linuxnft.ConfirmRoutedGeneration(ctx, e.Leases, native.Generation); err != nil {
		return empty, err
	}
	digest, err := record.Proof.Digest()
	observation := domain.RouteStageObservation{SchemaVersion: domain.RouteStageObservationVersion,
		Target: permit.Target, OperationID: permit.OperationID, ReceiptDigest: digest, ObservedAt: at.Format(time.RFC3339Nano),
		ObservationDigest: record.Proof.Receipt.ObservationDigest}
	if err != nil || !observation.Matches(*record.Proof) {
		return empty, domain.ErrRouteStageObservation
	}
	return domain.SignRouteStageObservation(observation, key)
}

func (e RoutedExecutor) validLinuxProtectionPermit(permit domain.RouteStagePermit, key ed25519.PrivateKey) bool {
	return len(key) == ed25519.PrivateKeySize && permit.Valid() && permit.Target.Stage == domain.ProtectIngress &&
		stagedLinuxAssignment(permit.Assignment) && permit.Target.Platform == string(compiler.RoutePlatformLinux) &&
		e.stagedRouteLeasesMatch(permit.Target.Scope)
}

func (e RoutedExecutor) authorizedLinuxProtection(raw []byte, permit domain.RouteStagePermit, at time.Time) (*compiler.LinuxStagedPlan, error) {
	artifact, _, err := compiler.VerifyStagedRoutePermit(raw, permit, at)
	if err != nil || artifact.Linux == nil {
		return nil, domain.ErrRouteStagePermit
	}
	if artifact.Linux.DNS != nil {
		if _, _, err := e.linuxStageDNSPlan(artifact.Linux); err != nil {
			return nil, err
		}
	}
	program := artifact.Linux.Program
	if !program.GuardNextHop || !stageLeaseMatchesChain(e.Leases.Prerouting, program.Prerouting) ||
		!stageLeaseMatchesChain(e.Leases.Forwarding, program.Forwarding) ||
		program.DevicePolicy != nil && program.DevicePolicy.WithdrawalOf != "" && permit.Assignment.PredecessorDigest == "" {
		return nil, domain.ErrRouteStagePermit
	}
	return artifact.Linux, nil
}

func (e RoutedExecutor) observeLinuxProtection(ctx context.Context, permit domain.RouteStagePermit, program domain.LinuxRoutedProgram, batchID string, replacement *linuxStageReplacement,
) (linuxnft.RoutedNFTObservation, error) {
	if replacement != nil {
		return linuxnft.ObserveRoutedStagePair(ctx, e.NFTPath, permit.Target.Scope.TenantID, e.Leases, replacement.Hold)
	}
	native, err := linuxnft.ObserveRoutedProtection(ctx, e.NFTPath, permit.Target.Scope.TenantID, e.Leases, program, batchID)
	if err != nil || native.Prerouting.Digest != program.Prerouting.BaseDigest {
		return linuxnft.RoutedNFTObservation{}, errors.Join(ErrRoutedState, err)
	}
	return native, nil
}

func confirmLinuxProtectionAuthorization(ctx context.Context, permit domain.RouteStagePermit, raw []byte,
	authorize func(context.Context) ([]byte, error),
) error {
	current, err := authorize(ctx)
	if err != nil || !bytes.Equal(current, raw) || !permit.ValidAt(time.Now()) {
		return errors.Join(domain.ErrRouteStagePermit, err)
	}
	return nil
}

func (e RoutedExecutor) newLinuxProtectionAttempt(permit domain.RouteStagePermit, key ed25519.PrivateKey,
	program domain.LinuxRoutedProgram, batchID string,
) (linuxProtectionAttempt, error) {
	binding, err := routedDigest(e)
	if err != nil {
		return linuxProtectionAttempt{}, err
	}
	signer := sha256.Sum256(key.Public().(ed25519.PublicKey))
	return linuxProtectionAttempt{Schema: linuxProtectionJournalSchema, Permit: permit, BindingDigest: binding,
		SignerDigest: hex.EncodeToString(signer[:]), BatchID: batchID,
		PreroutingBase: program.Prerouting.BaseDigest, ForwardingBase: program.Forwarding.BaseDigest}, nil
}

func linuxProtectionFile(permit domain.RouteStagePermit) string {
	return routeStageJournalFile("route-protect-", permit.Target.StepID, permit.Assignment.Fence)
}

func (e RoutedExecutor) readLinuxProtection(journal *nodeJournal, path string, scope domain.NodeRecoveryScope,
	key ed25519.PrivateKey,
) (linuxProtectionCheckpoint, bool, error) {
	var empty linuxProtectionCheckpoint
	for _, name := range []string{routedJournalFile, routedTransitionFile, routedReceiptJournalFile, routedConflictFile} {
		var info unix.Stat_t
		if err := unix.Fstatat(journal.dir, name, &info, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
			return empty, false, ErrRoutedState
		}
	}
	var record linuxProtectionCheckpoint
	found, err := journal.readRecord(path, routeStageJournalLimit, &record)
	if err != nil || !found {
		return record, found, err
	}
	attempt := record.Attempt
	binding, err := routedDigest(e)
	signerBytes := key.Public().(ed25519.PublicKey)
	fingerprint := sha256.Sum256(signerBytes)
	if err != nil || attempt.Schema != linuxProtectionJournalSchema || !e.validLinuxProtectionPermit(attempt.Permit, key) ||
		attempt.Permit.Target.Scope != scope || attempt.BindingDigest != binding || attempt.SignerDigest != hex.EncodeToString(fingerprint[:]) ||
		!validJournalDigest(attempt.BatchID) || !validJournalDigest(attempt.PreroutingBase) || !validJournalDigest(attempt.ForwardingBase) ||
		attempt.BeforeGeneration == 0 || (record.Protected == nil) != (record.Proof == nil) {
		return empty, false, ErrJournal
	}
	if (attempt.Replacement != nil) != (attempt.Permit.Assignment.PredecessorDigest != "") {
		return empty, false, ErrJournal
	}
	if attempt.Replacement != nil {
		encoded, encodeErr := json.Marshal(attempt)
		sig, decodeErr := base64.RawURLEncoding.Strict().DecodeString(record.AttemptSignature)
		if encodeErr != nil || decodeErr != nil || !ed25519.Verify(signerBytes, encoded, sig) || !attempt.Replacement.valid(attempt.Permit.Assignment, attempt.BatchID, key) {
			return empty, false, ErrJournal
		}
	} else if record.AttemptSignature != "" {
		return empty, false, ErrJournal
	}
	if record.Proof == nil {
		if record.Recovered != nil {
			return empty, false, ErrJournal
		}
		return record, true, nil
	}
	checkpointDigest, observedDigest, err := record.digests()
	signer := domain.NodeRecoverySigner{Scope: scope, PublicKey: base64.RawURLEncoding.EncodeToString(signerBytes)}
	if err != nil || record.Proof.Verify(attempt.Permit, signer) != nil ||
		record.Proof.Receipt.ObservedAt != record.Protected.ObservedAt ||
		record.Proof.Receipt.ObservationDigest != observedDigest || record.Proof.Receipt.JournalDigest != checkpointDigest {
		return empty, false, ErrJournal
	}
	if restored := record.Recovered; restored != nil {
		digest, err := record.Proof.Digest()
		payload, encodeErr := restored.payload()
		sig, decodeErr := base64.RawURLEncoding.Strict().DecodeString(restored.Signature)
		if err != nil || encodeErr != nil || decodeErr != nil || restored.ReceiptDigest != digest ||
			!validJournalDigest(restored.GuardDigest) || restored.ClassifierDigest != "" && !validJournalDigest(restored.ClassifierDigest) ||
			(attempt.Replacement != nil) != (restored.ClassifierDigest != "") || !ed25519.Verify(signerBytes, payload, sig) {
			return empty, false, ErrJournal
		}
	}
	return record, true, nil
}

func (record *linuxProtectionCheckpoint) signAttempt(key ed25519.PrivateKey) error {
	if record.Attempt.Replacement == nil {
		return nil
	}
	raw, err := json.Marshal(record.Attempt)
	if err != nil {
		return err
	}
	record.AttemptSignature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))
	return nil
}

func (record linuxProtectionCheckpoint) allowsRenewal(permit domain.RouteStagePermit, now time.Time) bool {
	old := record.Attempt.Permit
	expires, _ := time.Parse(time.RFC3339Nano, old.ExpiresAt)
	return old.Assignment == permit.Assignment && old.Target == permit.Target && permit.AttemptFence > old.AttemptFence &&
		!now.Before(expires)
}

func (record linuxProtectionCheckpoint) digests() (string, string, error) {
	if !validJournalDigest(record.Protected.GuardDigest) {
		return "", "", ErrJournal
	}
	journal, err := routedDigest(struct {
		Attempt   linuxProtectionAttempt `json:"attempt"`
		Protected linuxProtectedIngress  `json:"protected"`
	}{record.Attempt, *record.Protected})
	if err != nil {
		return "", "", err
	}
	observed, err := routedDigest(struct {
		Schema     string `json:"schemaVersion"`
		Program    string `json:"programSha256"`
		Batch      string `json:"batchId"`
		Prerouting string `json:"preroutingBaseSha256"`
		Forwarding string `json:"protectedForwardingSha256"`
	}{linuxProtectionJournalSchema, record.Attempt.Permit.Target.ProgramDigest, record.Attempt.BatchID,
		record.Attempt.PreroutingBase, record.Protected.GuardDigest})
	return journal, observed, err
}

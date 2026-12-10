//go:build linux

package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

type LinuxGuardChangeAuthorizer func(context.Context, domain.SignedRouteStageReceipt, *domain.RouteStageGuardChange) (domain.RouteStageGuardChange, []byte, error)

type linuxGuardChangeIntent struct {
	Change     domain.RouteStageGuardChange `json:"change"`
	Before     linuxActivationReadback      `json:"before"`
	FromBatch  string                       `json:"fromBatch"`
	ToBatch    string                       `json:"toBatch"`
	Generation uint32                       `json:"beforeGeneration"`
}

type linuxGuardChangeRecord struct {
	Intent          linuxGuardChangeIntent   `json:"intent"`
	Signature       string                   `json:"signature"`
	Result          *linuxActivationReadback `json:"result,omitempty"`
	ResultSignature string                   `json:"resultSignature,omitempty"`
}

func linuxGuardChangeFile(p domain.RouteStagePermit) string {
	return routeStageJournalFile("route-guard-change-", p.Target.StepID, p.Assignment.Fence)
}

func (r linuxGuardChangeRecord) resultPayload() ([]byte, error) {
	return json.Marshal(struct {
		Signature string                   `json:"intentSignature"`
		Result    *linuxActivationReadback `json:"result"`
	}{r.Signature, r.Result})
}

func readLinuxGuardChange(journal *nodeJournal, activation linuxActivationRecord, key ed25519.PrivateKey) (linuxGuardChangeRecord, bool, error) {
	var record, empty linuxGuardChangeRecord
	found, err := journal.readRecord(linuxGuardChangeFile(activation.Intent.Permit), routeStageJournalLimit, &record)
	if err != nil || !found {
		return empty, found, err
	}
	intent := record.Intent
	raw, err := json.Marshal(intent)
	sig, decodeErr := base64.RawURLEncoding.Strict().DecodeString(record.Signature)
	if err != nil || decodeErr != nil || activation.Receipt == nil || !intent.Change.Valid() || !intent.Change.Matches(*activation.Receipt) ||
		!validJournalDigest(intent.FromBatch) || !validJournalDigest(intent.ToBatch) || intent.Generation == 0 ||
		!validJournalDigest(intent.Before.GuardDigest) || !validJournalDigest(intent.Before.ClassifierDigest) ||
		!ed25519.Verify(key.Public().(ed25519.PublicKey), raw, sig) {
		return empty, false, ErrJournal
	}
	if record.Result != nil {
		raw, err = record.resultPayload()
		sig, decodeErr = base64.RawURLEncoding.Strict().DecodeString(record.ResultSignature)
		at, atErr := time.Parse(time.RFC3339Nano, record.Result.ObservedAt)
		if err != nil || decodeErr != nil || atErr != nil || at.IsZero() ||
			!validJournalDigest(record.Result.GuardDigest) || !validJournalDigest(record.Result.ClassifierDigest) ||
			!ed25519.Verify(key.Public().(ed25519.PublicKey), raw, sig) {
			return empty, false, ErrJournal
		}
	} else if record.ResultSignature != "" {
		return empty, false, ErrJournal
	}
	return record, true, nil
}

func (e RoutedExecutor) observeChangedLinuxGuard(ctx context.Context, activation linuxActivationRecord, program domain.LinuxRoutedProgram,
	change linuxGuardChangeRecord,
) (linuxnft.RoutedNFTObservation, error) {
	if change.Intent.Change.Action == "protect" {
		return linuxnft.ObserveRoutedProtection(ctx, e.NFTPath, activation.Intent.Permit.Target.Scope.TenantID, e.Leases, program, change.Intent.ToBatch)
	}
	return linuxnft.ObserveRoutedActivation(ctx, e.NFTPath, activation.Intent.Permit.Target.Scope.TenantID, e.Leases, program, change.Intent.ToBatch)
}

// effectiveLinuxRouteGuard retains the immutable installation proof while
// measuring a later fenced guard change from its separately signed checkpoint.
func (e RoutedExecutor) effectiveLinuxRouteGuard(ctx context.Context, journal *nodeJournal, activation linuxActivationRecord,
	program domain.LinuxRoutedProgram, key ed25519.PrivateKey,
) (linuxnft.RoutedNFTObservation, linuxActivationReadback, bool, error) {
	change, found, err := readLinuxGuardChange(journal, activation, key)
	if err != nil {
		return linuxnft.RoutedNFTObservation{}, linuxActivationReadback{}, false, err
	}
	if !found {
		native, err := e.observeLinuxActivation(ctx, activation.Intent, program)
		expected := *activation.Readback
		// A boot-time offline restore reproduces the signed rules with new
		// kernel handles, so the historical raw readback cannot match. The
		// locally signed marker records the exact native digests this node
		// installed from the same confirmed activation.
		if err == nil && !expected.matches(native) {
			if marker, ok := readLinuxOfflineRestoreMarker(journal, activation.Intent.Permit.Target.Scope, key); ok &&
				marker.Permit.Equal(activation.Intent.Permit) && marker.GuardDigest == native.Forwarding.Digest &&
				marker.ClassifierDigest == native.Prerouting.Digest {
				expected = linuxActivationReadback{GuardDigest: marker.GuardDigest, ClassifierDigest: marker.ClassifierDigest,
					ObservedAt: marker.ObservedAt}
			}
		}
		return native, expected, false, err
	}
	if change.Result == nil {
		return linuxnft.RoutedNFTObservation{}, linuxActivationReadback{}, false, ErrRoutedActivationUncertain
	}
	native, err := e.observeChangedLinuxGuard(ctx, activation, program, change)
	expected := *change.Result
	// The same marker that reconciles an offline-restored activation also
	// records a replayed guard change. Kernel handles change across reboot,
	// so the historical raw readback cannot match; the signed marker names
	// the exact digests this node installed from the same signed change.
	if err == nil && !expected.matches(native) {
		if marker, ok := readLinuxOfflineRestoreMarker(journal, activation.Intent.Permit.Target.Scope, key); ok &&
			marker.Permit.Equal(activation.Intent.Permit) && marker.GuardFence == change.Intent.Change.Fence &&
			marker.GuardAction == change.Intent.Change.Action && marker.GuardDigest == native.Forwarding.Digest &&
			marker.ClassifierDigest == native.Prerouting.Digest {
			expected = linuxActivationReadback{GuardDigest: marker.GuardDigest, ClassifierDigest: marker.ClassifierDigest,
				ObservedAt: marker.ObservedAt}
		}
	}
	return native, expected, change.Intent.Change.Action == "protect", err
}

// ChangeLinuxRouteGuard serializes a protection inverse or an explicitly
// requested resume with installation and local recovery. Communication errors
// never authorize a new write, and existing protection survives them.
func (e RoutedExecutor) ChangeLinuxRouteGuard(ctx context.Context, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	action string, authorize LinuxGuardChangeAuthorizer,
) (string, error) {
	if ctx == nil || authorize == nil || !e.acceptsLinuxActivation(permit, key) || action != "protect" && action != "resume" {
		return "", domain.ErrRouteStagePermit
	}
	journal, err := openRouteNodeJournal(e.JournalDirectory, permit.Assignment, key)
	if err != nil {
		return "", err
	}
	defer journal.close()
	activation, found, artifact, err := e.readLinuxActivation(journal, linuxActivationFile(permit), permit, key)
	if err != nil || !found || activation.Receipt == nil {
		return "", errors.Join(ErrJournal, err)
	}
	previous, exists, err := readLinuxGuardChange(journal, activation, key)
	if err != nil {
		return "", err
	}
	program := artifact.Linux.EffectiveProgram()
	if action == "resume" && activation.Intent.DNS != nil {
		dns, err := e.resolveLinuxStageDNS(journal, permit, artifact.Linux, key)
		if err != nil || dns == nil {
			return "", errors.Join(linuxnft.ErrLinuxDNSBinding, err)
		}
		if err := dns.verify(ctx); err != nil {
			return "", err
		}
	}
	if exists && previous.Result == nil {
		native, readErr := e.observeChangedLinuxGuard(ctx, activation, program, previous)
		if readErr != nil {
			return "", readErr
		}
		if native.Prerouting.Installed && native.Forwarding.Installed {
			if err := e.finishLinuxGuardChange(ctx, journal, permit, &previous, native, key); err != nil {
				return "", err
			}
		}
	}
	if exists && previous.Result != nil && previous.Intent.Change.Action == "protect" && action == "protect" {
		native, err := e.observeChangedLinuxGuard(ctx, activation, program, previous)
		if err != nil || !previous.Result.matches(native) {
			return "", errors.Join(ErrRoutedActivationUncertain, err)
		}
		return "dependency-held", nil
	}
	if exists && previous.Result != nil && previous.Intent.Change.Action == "resume" && action == "resume" {
		native, err := e.observeChangedLinuxGuard(ctx, activation, program, previous)
		if err != nil || !previous.Result.matches(native) {
			return "", errors.Join(ErrRoutedActivationUncertain, err)
		}
		return "resumed", nil
	}
	change, projection, err := authorize(ctx, *activation.Receipt, nil)
	if err != nil {
		return "", err
	}
	if change.Action != action || !change.ValidAt(time.Now()) || !change.Matches(*activation.Receipt) || !bytes.Equal(projection, activation.Intent.Projection) {
		return "", domain.ErrRouteStagePermit
	}
	verify := func() error {
		current, raw, err := authorize(ctx, *activation.Receipt, &change)
		if err != nil || current != change || !bytes.Equal(raw, projection) || !change.ValidAt(time.Now()) {
			return errors.Join(domain.ErrRouteStagePermit, err)
		}
		return nil
	}
	var record linuxGuardChangeRecord
	if exists && previous.Intent.Change.Fence >= change.Fence {
		if previous.Intent.Change != change {
			return "", domain.ErrRouteStagePermit
		}
		record = previous
	} else {
		before := *activation.Readback
		fromBatch := activation.Intent.BatchID
		if exists {
			if previous.Result == nil {
				if previous.Intent.Change.Action != action {
					return "", ErrRoutedActivationUncertain
				}
				before, fromBatch = previous.Intent.Before, previous.Intent.FromBatch
			} else {
				before, fromBatch = *previous.Result, previous.Intent.ToBatch
				if previous.Intent.Change.Action == action {
					return "", domain.ErrRouteStagePermit
				}
			}
		} else if action == "resume" {
			return "", domain.ErrRouteStagePermit
		}
		var native linuxnft.RoutedNFTObservation
		if action == "protect" {
			native, err = linuxnft.ObserveRoutedActivation(ctx, e.NFTPath, permit.Target.Scope.TenantID, e.Leases, program, fromBatch)
		} else {
			native, err = linuxnft.ObserveRoutedProtection(ctx, e.NFTPath, permit.Target.Scope.TenantID, e.Leases, program, fromBatch)
		}
		if err != nil || !before.matches(native) {
			return "", errors.Join(ErrRoutedActivationUncertain, err)
		}
		batch, err := routedDigest(change)
		if err != nil {
			return "", err
		}
		record.Intent = linuxGuardChangeIntent{Change: change, Before: before, FromBatch: fromBatch, ToBatch: batch, Generation: native.Generation}
		raw, err := json.Marshal(record.Intent)
		if err != nil {
			return "", err
		}
		record.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))
		if err := journal.writeRecord(linuxGuardChangeFile(permit), routeStageJournalLimit, record); err != nil {
			return "", err
		}
	}
	native, err := e.observeChangedLinuxGuard(ctx, activation, program, record)
	if err != nil {
		return "", fmt.Errorf("guard change target readback: %w", err)
	}
	if !native.Prerouting.Installed || !native.Forwarding.Installed {
		if record.Result != nil {
			return "", ErrRoutedActivationUncertain
		}
		if action == "resume" {
			if err := e.verifyLinuxActivationPaths(ctx, artifact, activation.Intent); err != nil {
				return "", err
			}
			native, err = linuxnft.ObserveRoutedProtection(ctx, e.NFTPath, permit.Target.Scope.TenantID, e.Leases, program, record.Intent.FromBatch)
		} else {
			native, err = linuxnft.ObserveRoutedActivation(ctx, e.NFTPath, permit.Target.Scope.TenantID, e.Leases, program, record.Intent.FromBatch)
		}
		if err != nil || !record.Intent.Before.matches(native) || native.Generation != record.Intent.Generation {
			return "", fmt.Errorf("guard change predecessor readback: %w", errors.Join(ErrRoutedActivationUncertain, err))
		}
		if err := verify(); err != nil {
			return "", err
		}
		if action == "protect" {
			native, err = linuxnft.RestoreRoutedStageProtection(ctx, e.NFTPath, permit.Target.Scope.TenantID, e.Leases, program,
				record.Intent.ToBatch, record.Intent.FromBatch, native)
		} else {
			expires, _ := time.Parse(time.RFC3339Nano, change.ExpiresAt)
			native, err = linuxnft.ActivateRoutedStage(ctx, e.NFTPath, permit.Target.Scope.TenantID, e.Leases, program,
				record.Intent.FromBatch, record.Intent.ToBatch, native, expires)
		}
		if err != nil {
			return "", fmt.Errorf("guard change native %s: %w", action, err)
		}
	}
	if action == "resume" {
		if err := e.verifyLinuxActivationPaths(ctx, artifact, activation.Intent); err != nil {
			return "", err
		}
	}
	if err := verify(); err != nil {
		return "", err
	}
	if err := linuxnft.ConfirmRoutedGeneration(ctx, e.Leases, native.Generation); err != nil {
		return "", err
	}
	if record.Result != nil {
		if !record.Result.matches(native) {
			return "", ErrRoutedActivationUncertain
		}
	} else {
		if err := e.finishLinuxGuardChange(ctx, journal, permit, &record, native, key); err != nil {
			return "", err
		}
	}
	if action == "protect" {
		return "dependency-held", nil
	}
	return "resumed", nil
}

func (e RoutedExecutor) finishLinuxGuardChange(ctx context.Context, journal *nodeJournal, permit domain.RouteStagePermit,
	record *linuxGuardChangeRecord, native linuxnft.RoutedNFTObservation, key ed25519.PrivateKey,
) error {
	if !native.Prerouting.Installed || !native.Forwarding.Installed {
		return ErrRoutedActivationUncertain
	}
	if err := linuxnft.ConfirmRoutedGeneration(ctx, e.Leases, native.Generation); err != nil {
		return err
	}
	record.Result = &linuxActivationReadback{GuardDigest: native.Forwarding.Digest, ClassifierDigest: native.Prerouting.Digest,
		ObservedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	raw, err := record.resultPayload()
	if err != nil {
		return err
	}
	record.ResultSignature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))
	return journal.writeRecord(linuxGuardChangeFile(permit), routeStageJournalLimit, record)
}

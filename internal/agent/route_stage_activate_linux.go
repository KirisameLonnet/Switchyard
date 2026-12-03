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
	"reflect"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
	"switchyard/internal/platform/linuxroute"
)

const linuxActivationSchema = "switchyard.linux-activate-ingress-checkpoint.v2"

var ErrRoutedActivationCompensated = errors.New("Linux activation returned to its owned drop-only guard")
var ErrRoutedActivationUncertain = errors.New("Linux activation ownership could not be verified")

type linuxActivationIntent struct {
	Schema               string                        `json:"schemaVersion"`
	Permit               domain.RouteStagePermit       `json:"permit"`
	Projection           json.RawMessage               `json:"projection"`
	Binding              string                        `json:"bindingSha256"`
	BatchID              string                        `json:"batchId"`
	HoldID               string                        `json:"holdBatchId"`
	HoldDigest           string                        `json:"heldGuardSha256"`
	Before               uint32                        `json:"beforeGeneration"`
	EgressDigest         string                        `json:"egressSha256"`
	ReturnDigest         string                        `json:"returnSha256"`
	Replacement          *linuxStageReplacement        `json:"replacement,omitempty"`
	HoldPreroutingDigest string                        `json:"heldPreroutingSha256,omitempty"`
	DNS                  *linuxnft.LinuxDNSPreparation `json:"dns,omitempty"`
	DNSWithdrawal        bool                          `json:"dnsWithdrawal,omitempty"`
}

type linuxActivationReadback struct {
	GuardDigest      string `json:"guardSha256"`
	ClassifierDigest string `json:"classifierSha256"`
	ObservedAt       string `json:"observedAt"`
	DNSDigest        string `json:"dnsSha256,omitempty"`
	RetiredMesh      string `json:"retiredMeshSha256,omitempty"`
}

type linuxActivationRecord struct {
	Intent            linuxActivationIntent           `json:"intent"`
	Signature         string                          `json:"signature"`
	Readback          *linuxActivationReadback        `json:"readback,omitempty"`
	Receipt           *domain.SignedRouteStageReceipt `json:"receipt,omitempty"`
	Restoring         bool                            `json:"restoring,omitempty"`
	Compensated       bool                            `json:"compensated,omitempty"`
	RetirementStarted bool                            `json:"retirementStarted,omitempty"`
}

// ActivateLinuxRouteIngress installs both leased chains in one kernel
// transaction under the exact staged authorization and signed pre-state.
func (e RoutedExecutor) ActivateLinuxRouteIngress(ctx context.Context, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context) ([]byte, error),
) (domain.SignedRouteStageReceipt, error) {
	var empty domain.SignedRouteStageReceipt
	if ctx == nil || authorize == nil || !e.acceptsLinuxActivation(permit, key) {
		return empty, domain.ErrRouteStagePermit
	}
	journal, err := openRouteNodeJournal(e.JournalDirectory, permit.Assignment, key)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	file := linuxActivationFile(permit)
	record, found, artifact, err := e.readLinuxActivationAttempt(ctx, journal, file, permit, key)
	if err != nil {
		return empty, err
	}
	if record.Receipt != nil {
		if err := archiveLinuxStageActivation(journal, record); err != nil {
			return empty, err
		}
	}
	now := time.Now()
	expiry, _ := time.Parse(time.RFC3339Nano, permit.ExpiresAt)
	if found && record.Compensated {
		return empty, ErrRoutedActivationCompensated
	}
	if found && record.Receipt != nil && !now.Before(expiry) {
		// The receiver alone can acknowledge exact historical receipt replay.
		return *record.Receipt, nil
	}
	if found && record.Restoring {
		return empty, e.compensateLinuxActivation(ctx, journal, file, &record, artifact, key)
	}

	raw, err := authorize(ctx)
	if err != nil || !permit.ValidAt(time.Now()) {
		return empty, e.rejectLinuxActivation(ctx, journal, file, &record, artifact, key, errors.Join(domain.ErrRouteStagePermit, err))
	}
	if found {
		if !bytes.Equal(raw, record.Intent.Projection) {
			return empty, e.rejectLinuxActivation(ctx, journal, file, &record, artifact, key, domain.ErrRouteStagePermit)
		}
		hold, egress, back, err := e.pinnedLinuxActivationPreparations(journal, permit, key)
		if err != nil || hold.Attempt.BatchID != record.Intent.HoldID || hold.guardDigest() != record.Intent.HoldDigest ||
			!reflect.DeepEqual(hold.Attempt.Replacement, record.Intent.Replacement) ||
			record.Intent.Replacement != nil && hold.preroutingDigest() != record.Intent.HoldPreroutingDigest ||
			egress != record.Intent.EgressDigest || back != record.Intent.ReturnDigest {
			return empty, e.rejectLinuxActivation(ctx, journal, file, &record, artifact, key, errors.Join(domain.ErrRouteStagePermit, err))
		}
	} else {
		artifact, _, err = compiler.VerifyStagedRoutePermit(raw, permit, now)
		if err != nil || !e.activationArtifactMatches(artifact) {
			return empty, domain.ErrRouteStagePermit
		}
		record, err = e.startLinuxActivation(ctx, journal, file, raw, artifact, permit, key)
		if err != nil {
			return empty, err
		}
	}

	verify := func() error {
		return confirmLinuxProtectionAuthorization(ctx, permit, raw, authorize)
	}
	var dns *linuxStageDNSChange
	if record.Intent.DNS != nil {
		dns, err = e.resolveLinuxStageDNS(journal, permit, artifact.Linux, key)
		if err != nil || dns == nil {
			return empty, errors.Join(linuxnft.ErrLinuxDNSBinding, err)
		}
	}
	program := artifact.Linux.EffectiveProgram()
	active, err := e.observeLinuxActivation(ctx, record.Intent, program)
	if err != nil {
		return empty, e.rejectLinuxActivation(ctx, journal, file, &record, artifact, key, err)
	}
	if !active.Prerouting.Installed || !active.Forwarding.Installed {
		if record.Receipt != nil || record.RetirementStarted {
			return empty, ErrRoutedActivationUncertain
		}
		if dns != nil {
			if err := verify(); err != nil {
				return empty, e.rejectLinuxActivation(ctx, journal, file, &record, artifact, key, err)
			}
			activate, cancel := context.WithDeadline(ctx, expiry)
			err = linuxnft.ApplyLinuxDNS(activate, dns.profile, dns.previous, dns.candidate, *record.Intent.DNS, e.restartLinuxStageDNS)
			cancel()
			if err != nil {
				return empty, e.rejectLinuxActivation(ctx, journal, file, &record, artifact, key, err)
			}
		}
		active, err = e.applyLinuxActivation(ctx, record.Intent, artifact, dns, expiry, verify)
		if err != nil {
			return empty, e.rejectLinuxActivation(ctx, journal, file, &record, artifact, key, err)
		}
	}
	if err := e.verifyLinuxActivationPaths(ctx, artifact, record.Intent); err != nil {
		return empty, e.rejectLinuxActivation(ctx, journal, file, &record, artifact, key, err)
	}
	if err := dns.verify(ctx); err != nil {
		return empty, e.rejectLinuxActivation(ctx, journal, file, &record, artifact, key, err)
	}
	if err := verify(); err != nil {
		return empty, e.rejectLinuxActivation(ctx, journal, file, &record, artifact, key, err)
	}
	if err := linuxnft.ConfirmRoutedGeneration(ctx, e.Leases, active.Generation); err != nil {
		return empty, e.rejectLinuxActivation(ctx, journal, file, &record, artifact, key, err)
	}
	retired := ""
	if artifact.Linux.RetireMesh {
		prior, digest, err := e.linuxMeshRetirement(journal, permit, key)
		if err != nil || compiler.LinuxRoutedProgramDigest(prior.Program) != artifact.Linux.Program.MeshRetirementOf {
			return empty, e.rejectLinuxActivation(ctx, journal, file, &record, artifact, key, errors.Join(ErrJournal, err))
		}
		lease := e.Leases.Prerouting
		if record.Receipt != nil {
			if record.Readback.RetiredMesh != digest {
				return empty, ErrJournal
			}
			err = linuxroute.VerifyRetiredMeshEgress(ctx, lease.Device, lease.Inode, prior.Program, prior.MeshEgress, *e.MeshRoutePool)
		} else {
			if !record.RetirementStarted {
				record.RetirementStarted = true
				if err := journal.writeRecord(file, routeStageJournalLimit, record); err != nil {
					return empty, errors.Join(ErrRoutedActivationUncertain, err)
				}
			}
			err = linuxroute.RetireOwnedMeshEgress(ctx, lease.Device, lease.Inode, prior.Program, prior.MeshEgress, *e.MeshRoutePool,
				func(ctx context.Context) error {
					if err := confirmLinuxProtectionAuthorization(ctx, permit, raw, authorize); err != nil {
						return err
					}
					return linuxnft.ConfirmRoutedGeneration(ctx, e.Leases, active.Generation)
				})
		}
		if err != nil {
			return empty, errors.Join(ErrRoutedActivationUncertain, err)
		}
		if err := verify(); err != nil {
			return empty, err
		}
		retired = digest
	}
	if record.Receipt != nil {
		if !record.Readback.matches(active) {
			return empty, ErrRoutedActivationUncertain
		}
		if err := dns.retire(ctx); err != nil {
			return empty, err
		}
		return *record.Receipt, nil
	}
	record.Readback = &linuxActivationReadback{GuardDigest: active.Forwarding.Digest, ClassifierDigest: active.Prerouting.Digest,
		ObservedAt: time.Now().UTC().Format(time.RFC3339Nano), RetiredMesh: retired}
	if record.Intent.DNS != nil {
		record.Readback.DNSDigest = record.Intent.DNS.CandidateSHA256
	}
	checkpoint, observed, err := record.digests()
	if err != nil {
		return empty, e.rejectLinuxActivation(ctx, journal, file, &record, artifact, key, err)
	}
	proof, err := domain.SignRouteStageReceipt(domain.RouteStageReceipt{SchemaVersion: domain.RouteStageReceiptVersion,
		Permit: permit, ObservedAt: record.Readback.ObservedAt, ObservationDigest: observed, JournalDigest: checkpoint}, key)
	if err != nil {
		return empty, e.rejectLinuxActivation(ctx, journal, file, &record, artifact, key, err)
	}
	record.Receipt = &proof
	if err := journal.writeRecord(file, routeStageJournalLimit, record); err != nil {
		// A write error may have occurred after rename. Reopen through the
		// next invocation before deciding ownership or reversing anything.
		return empty, errors.Join(ErrRoutedActivationUncertain, err)
	}
	if err := archiveLinuxStageActivation(journal, record); err != nil {
		return empty, err
	}
	if err := dns.retire(ctx); err != nil {
		return empty, err
	}
	return proof, nil
}

func (e RoutedExecutor) startLinuxActivation(ctx context.Context, journal *nodeJournal, file string, raw []byte,
	artifact compiler.StagedRouteNodeArtifact, permit domain.RouteStagePermit, key ed25519.PrivateKey,
) (linuxActivationRecord, error) {
	var empty linuxActivationRecord
	if artifact.Linux.RetireMesh {
		prior, _, err := e.linuxMeshRetirement(journal, permit, key)
		if err != nil || compiler.LinuxRoutedProgramDigest(prior.Program) != artifact.Linux.Program.MeshRetirementOf {
			return empty, errors.Join(ErrJournal, err)
		}
	}
	hold, egress, back, err := e.pinnedLinuxActivationPreparations(journal, permit, key)
	if err != nil {
		return empty, err
	}
	binding, err := routedDigest(e)
	if err != nil {
		return empty, err
	}
	batch := make([]byte, sha256.Size)
	if _, err := rand.Read(batch); err != nil {
		return empty, err
	}
	intent := linuxActivationIntent{Schema: linuxActivationSchema, Permit: permit, Projection: raw, Binding: binding,
		BatchID: hex.EncodeToString(batch), HoldID: hold.Attempt.BatchID, HoldDigest: hold.guardDigest(),
		EgressDigest: egress, ReturnDigest: back, Replacement: hold.Attempt.Replacement}
	if intent.Replacement != nil {
		intent.HoldPreroutingDigest = hold.preroutingDigest()
	}
	native, err := e.observeLinuxActivationHold(ctx, intent, artifact.Linux.Program)
	if err != nil || !native.Forwarding.Installed || !native.Prerouting.Installed ||
		native.Forwarding.Digest != intent.HoldDigest || native.Prerouting.Digest != hold.preroutingDigest() {
		return empty, errors.Join(ErrRoutedActivationUncertain, err)
	}
	intent.Before = native.Generation
	dns, err := e.resolveLinuxStageDNS(journal, permit, artifact.Linux, key)
	if err != nil {
		return empty, err
	}
	if dns != nil {
		prepared, err := linuxnft.PrepareLinuxDNS(ctx, dns.profile, dns.previous, dns.candidate)
		if err != nil {
			return empty, err
		}
		intent.DNS = &prepared
		intent.DNSWithdrawal = artifact.Linux.DNS == nil
	}
	encoded, err := json.Marshal(intent)
	if err != nil {
		return empty, err
	}
	record := linuxActivationRecord{Intent: intent, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, encoded))}
	if err := journal.writeRecord(file, routeStageJournalLimit, record); err != nil {
		return empty, err
	}
	return record, nil
}

func (e RoutedExecutor) applyLinuxActivation(ctx context.Context, intent linuxActivationIntent,
	artifact compiler.StagedRouteNodeArtifact, dns *linuxStageDNSChange, expiry time.Time, verify func() error,
) (linuxnft.RoutedNFTObservation, error) {
	var empty linuxnft.RoutedNFTObservation
	program := artifact.Linux.EffectiveProgram()
	native, err := e.observeLinuxActivationHold(ctx, intent, program)
	if err != nil || !native.Forwarding.Installed || !native.Prerouting.Installed ||
		native.Forwarding.Digest != intent.HoldDigest || intent.DNS == nil && native.Generation != intent.Before {
		return empty, errors.Join(ErrRoutedActivationUncertain, err)
	}
	if err := e.verifyLinuxActivationPaths(ctx, artifact, intent); err != nil {
		return empty, err
	}
	if err := dns.verify(ctx); err != nil {
		return empty, err
	}
	if err := verify(); err != nil {
		return empty, err
	}
	if replacement := intent.Replacement; replacement != nil {
		if native.Prerouting.Digest != intent.HoldPreroutingDigest {
			return empty, ErrRoutedActivationUncertain
		}
		return linuxnft.ReplaceRoutedStagePair(ctx, e.NFTPath, intent.Permit.Target.Scope.TenantID, e.Leases, replacement.Hold,
			linuxnft.ActiveRoutedStagePair(program, intent.BatchID), native, expiry, false, false)
	}
	return linuxnft.ActivateRoutedStage(ctx, e.NFTPath, intent.Permit.Target.Scope.TenantID, e.Leases, program, intent.HoldID, intent.BatchID, native, expiry)
}

func (e RoutedExecutor) verifyLinuxActivationPaths(ctx context.Context, artifact compiler.StagedRouteNodeArtifact, intent linuxActivationIntent) error {
	egress, err := e.observeLinuxRouteEgress(ctx, artifact)
	if err != nil || egress != intent.EgressDigest {
		return errors.Join(ErrRoutedState, err)
	}
	back, err := e.observeLinuxRouteReturn(ctx, artifact)
	if err != nil || back != intent.ReturnDigest {
		return errors.Join(ErrRoutedState, err)
	}
	return nil
}

func (e RoutedExecutor) observeLinuxActivation(ctx context.Context, intent linuxActivationIntent, program domain.LinuxRoutedProgram) (linuxnft.RoutedNFTObservation, error) {
	return linuxnft.ObserveRoutedActivation(ctx, e.NFTPath, intent.Permit.Target.Scope.TenantID, e.Leases, program, intent.BatchID)
}

func (e RoutedExecutor) observeLinuxActivationHold(ctx context.Context, intent linuxActivationIntent, program domain.LinuxRoutedProgram) (linuxnft.RoutedNFTObservation, error) {
	if intent.Replacement != nil {
		return linuxnft.ObserveRoutedStagePair(ctx, e.NFTPath, intent.Permit.Target.Scope.TenantID, e.Leases, intent.Replacement.Hold)
	}
	return linuxnft.ObserveRoutedProtection(ctx, e.NFTPath, intent.Permit.Target.Scope.TenantID, e.Leases, program, intent.HoldID)
}

func (e RoutedExecutor) rejectLinuxActivation(ctx context.Context, journal *nodeJournal, file string, record *linuxActivationRecord,
	artifact compiler.StagedRouteNodeArtifact, key ed25519.PrivateKey, cause error,
) error {
	if record.Intent.BatchID == "" || record.Receipt != nil || record.RetirementStarted {
		return cause
	}
	return errors.Join(cause, e.compensateLinuxActivation(ctx, journal, file, record, artifact, key))
}

func (e RoutedExecutor) compensateLinuxActivation(ctx context.Context, journal *nodeJournal, file string, record *linuxActivationRecord,
	artifact compiler.StagedRouteNodeArtifact, key ed25519.PrivateKey,
) error {
	if record.RetirementStarted {
		return ErrRoutedActivationUncertain
	}
	rollback, cancel := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
	defer cancel()
	intent := record.Intent
	program := artifact.Linux.EffectiveProgram()
	active, err := e.observeLinuxActivation(rollback, intent, program)
	if err != nil {
		return errors.Join(ErrRoutedActivationUncertain, err)
	}
	if active.Prerouting.Installed && active.Forwarding.Installed {
		if !record.Restoring {
			record.Restoring = true
			if err := journal.writeRecord(file, routeStageJournalLimit, record); err != nil {
				return errors.Join(ErrRoutedActivationUncertain, err)
			}
		}
		var restoreErr error
		if replacement := intent.Replacement; replacement != nil {
			_, restoreErr = linuxnft.ReplaceRoutedStagePair(rollback, e.NFTPath, intent.Permit.Target.Scope.TenantID, e.Leases,
				linuxnft.ActiveRoutedStagePair(program, intent.BatchID), replacement.Hold, active, time.Time{}, false, true)
		} else {
			_, restoreErr = linuxnft.RestoreRoutedStageProtection(rollback, e.NFTPath, intent.Permit.Target.Scope.TenantID, e.Leases, program, intent.HoldID, intent.BatchID, active)
		}
		if restoreErr != nil {
			return errors.Join(ErrRoutedActivationUncertain, restoreErr)
		}
	} else {
		held, err := e.observeLinuxActivationHold(rollback, intent, program)
		if err != nil || !held.Forwarding.Installed || !held.Prerouting.Installed ||
			intent.Replacement == nil && held.Prerouting.Digest != program.Prerouting.BaseDigest {
			return errors.Join(ErrRoutedActivationUncertain, err)
		}
		if !record.Restoring {
			if held.Forwarding.Digest != intent.HoldDigest || intent.Replacement != nil && held.Prerouting.Digest != intent.HoldPreroutingDigest {
				return ErrRoutedActivationUncertain
			}
			if intent.DNS == nil {
				return nil // The original hold survived and needs no compensation.
			}
			record.Restoring = true
			if err := journal.writeRecord(file, routeStageJournalLimit, record); err != nil {
				return errors.Join(ErrRoutedActivationUncertain, err)
			}
		}
	}
	if intent.DNS != nil {
		dns, err := e.resolveLinuxStageDNS(journal, intent.Permit, artifact.Linux, key)
		if err != nil || dns == nil {
			return errors.Join(ErrRoutedActivationUncertain, linuxnft.ErrLinuxDNSBinding, err)
		}
		err = linuxnft.RollbackPreparedLinuxDNS(rollback, dns.profile, dns.previous, dns.candidate, *intent.DNS, e.restartLinuxStageDNS)
		if err != nil {
			return errors.Join(ErrRoutedActivationUncertain, err)
		}
	}
	record.Compensated = true
	if err := journal.writeRecord(file, routeStageJournalLimit, record); err != nil {
		return errors.Join(ErrRoutedActivationUncertain, err)
	}
	return ErrRoutedActivationCompensated
}

func (e RoutedExecutor) acceptsLinuxActivation(permit domain.RouteStagePermit, key ed25519.PrivateKey) bool {
	return len(key) == ed25519.PrivateKeySize && permit.Valid() && permit.Target.Stage == domain.ActivateIngress &&
		stagedLinuxAssignment(permit.Assignment) && permit.Target.Platform == string(compiler.RoutePlatformLinux) &&
		e.stagedRouteLeasesMatch(permit.Target.Scope)
}

func (e RoutedExecutor) activationArtifactMatches(artifact compiler.StagedRouteNodeArtifact) bool {
	if artifact.Linux == nil {
		return false
	}
	program := artifact.Linux.Program
	return program.GuardNextHop && (len(program.Routes) > 0 || program.DevicePolicy != nil || artifact.Linux.RetireMesh) &&
		stageLeaseMatchesChain(e.Leases.Prerouting, program.Prerouting) && stageLeaseMatchesChain(e.Leases.Forwarding, program.Forwarding)
}

func linuxActivationFile(permit domain.RouteStagePermit) string {
	return routeStageJournalFile("route-activate-", permit.Target.StepID, permit.Assignment.Fence)
}

func linuxActivationFileForStep(step string) string {
	return "route-activate-" + step + ".json"
}

func (r linuxActivationReadback) matches(native linuxnft.RoutedNFTObservation) bool {
	return native.Prerouting.Installed && native.Forwarding.Installed && r.GuardDigest == native.Forwarding.Digest &&
		r.ClassifierDigest == native.Prerouting.Digest
}

//go:build linux

package agent

import (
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

const (
	linuxOfflineRestoreSchema = "switchyard.linux-offline-restore.v1"
	linuxOfflineRestoreFile   = "offline-restore.json"
	offlineRestoreWindow      = time.Minute
)

var (
	ErrLinuxOfflineNoArtifact  = errors.New("no signed confirmed Linux route activation is stored locally")
	ErrLinuxOfflineUnconfirmed = errors.New("the stored Linux route activation is not signed and confirmed")
	ErrLinuxOfflineRestore     = errors.New("Linux offline route restore was refused")
)

// LinuxOfflineRestoreResult is the operator-facing outcome of one boot-time
// restore attempt. It is emitted as JSON by node-routed-restore-offline.
type LinuxOfflineRestoreResult struct {
	Schema           string `json:"schemaVersion"`
	State            string `json:"state"`
	OfflineRestore   bool   `json:"offlineRestore"`
	OperationID      string `json:"operationId,omitempty"`
	WorkID           string `json:"workId,omitempty"`
	Revision         uint64 `json:"revision,omitempty"`
	PlanHash         string `json:"planHash,omitempty"`
	ProgramDigest    string `json:"programSha256,omitempty"`
	GuardDigest      string `json:"guardSha256,omitempty"`
	ClassifierDigest string `json:"classifierSha256,omitempty"`
	FailClosed       bool   `json:"failClosed,omitempty"`
	Error            string `json:"error,omitempty"`
}

// linuxOfflineRestoreRecord marks that the currently confirmed activation was
// reinstalled locally while the control plane was unreachable. The follow
// loop attaches it to the first normal reconciliation report.
type linuxOfflineRestoreRecord struct {
	Schema           string                  `json:"schemaVersion"`
	Permit           domain.RouteStagePermit `json:"permit"`
	ReceiptDigest    string                  `json:"receiptSha256"`
	ObservedAt       string                  `json:"observedAt"`
	GuardDigest      string                  `json:"guardSha256"`
	ClassifierDigest string                  `json:"classifierSha256"`
	Signature        string                  `json:"signature"`
}

type linuxOfflineRestorePayload struct {
	Schema        string `json:"schemaVersion"`
	PermitDigest  string `json:"permitSha256"`
	ReceiptDigest string `json:"receiptSha256"`
	ObservedAt    string `json:"observedAt"`
	GuardDigest   string `json:"guardSha256"`
	Classifier    string `json:"classifierSha256"`
}

// RestoreLinuxOfflineActivation reinstalls the last locally signed and
// confirmed staged activation when the control plane cannot be reached. The
// confirmed plan is never rewritten: it is verified against the node key,
// the authority permit binding and the exact node identity before the
// existing protection and activation transactions are replayed.
func (e RoutedExecutor) RestoreLinuxOfflineActivation(ctx context.Context, scope domain.NodeRecoveryScope,
	key ed25519.PrivateKey,
) (LinuxOfflineRestoreResult, error) {
	result := LinuxOfflineRestoreResult{Schema: linuxOfflineRestoreSchema, OfflineRestore: true, State: "refused"}
	if ctx == nil || len(key) != ed25519.PrivateKeySize || !e.stagedRouteLeasesMatch(scope) || e.NFTPath == "" {
		result.Error = domain.ErrRouteStagePermit.Error()
		return result, domain.ErrRouteStagePermit
	}
	journal, err := openNodeJournalRaw(e.JournalDirectory)
	if err != nil {
		result.Error = err.Error()
		return result, err
	}
	defer journal.close()
	if _, fenced, err := readRouteAuthorityFence(journal, key); err != nil || fenced {
		if err == nil {
			err = ErrRouteAuthorityFenced
		}
		return e.refuseLinuxOfflineRestore(ctx, scope, result, err)
	}
	record, artifact, err := e.readLinuxOfflineActivation(journal, scope, key)
	if err != nil {
		return e.refuseLinuxOfflineRestore(ctx, scope, result, err)
	}
	program := artifact.Linux.EffectiveProgram()
	result.OperationID = record.Intent.Permit.OperationID
	result.WorkID = record.Intent.Permit.Assignment.Release.WorkID
	result.Revision = record.Intent.Permit.Assignment.Release.Revision
	result.PlanHash = record.Intent.Permit.Assignment.Release.PlanHash
	result.ProgramDigest = record.Intent.Permit.Target.ProgramDigest

	if native, err := linuxnft.ObserveRoutedActivation(ctx, e.NFTPath, scope.TenantID, e.Leases, program, record.Intent.BatchID); err == nil &&
		native.Prerouting.Installed && native.Forwarding.Installed {
		if err := e.verifyLinuxActivationPaths(ctx, artifact, record.Intent); err == nil {
			result.State = "already-installed"
			result.GuardDigest, result.ClassifierDigest = native.Forwarding.Digest, native.Prerouting.Digest
			return result, nil
		}
	}

	if _, err := linuxnft.ClearRoutedFailClosed(ctx, e.NFTPath, e.Leases); err != nil {
		return e.refuseLinuxOfflineRestore(ctx, scope, result, err)
	}
	neutral, err := linuxnft.ObserveNeutralRouted(ctx, e.NFTPath, scope.TenantID, e.Leases, program)
	if err != nil {
		return e.refuseLinuxOfflineRestore(ctx, scope, result, err)
	}
	if neutral.Prerouting != program.Prerouting.BaseDigest || neutral.Forwarding != program.Forwarding.BaseDigest {
		empty, err := linuxnft.RoutedChainsEmpty(ctx, e.NFTPath, e.Leases)
		if err != nil || !empty {
			return e.refuseLinuxOfflineRestore(ctx, scope, result, errors.Join(ErrRoutedState, err))
		}
		// The native base chains were recreated by the boot sequence. The
		// signed plan keeps the same rules; only its empty-base watermark is
		// rebased to the freshly observed empty chains.
		program.Prerouting.BaseDigest = neutral.Prerouting
		program.Forwarding.BaseDigest = neutral.Forwarding
	}
	if err := e.restoreLinuxOfflineMesh(ctx, journal, record, artifact); err != nil {
		return e.refuseLinuxOfflineRestore(ctx, scope, result, err)
	}
	if _, err := linuxnft.PrepareRoutedProtection(ctx, e.NFTPath, scope.TenantID, e.Leases, program); err != nil {
		return e.refuseLinuxOfflineRestore(ctx, scope, result, err)
	}
	hold, err := linuxnft.ObserveRoutedProtection(ctx, e.NFTPath, scope.TenantID, e.Leases, program, record.Intent.HoldID)
	if err != nil {
		return e.refuseLinuxOfflineRestore(ctx, scope, result, err)
	}
	expiry := time.Now().Add(offlineRestoreWindow)
	native, err := linuxnft.ActivateRoutedProtection(ctx, e.NFTPath, scope.TenantID, e.Leases, program, hold, expiry, record.Intent.HoldID)
	if err != nil {
		return e.refuseLinuxOfflineRestore(ctx, scope, result, err)
	}
	dns, err := e.resolveLinuxStageDNS(journal, record.Intent.Permit, artifact.Linux, key)
	if err != nil || dns != nil && record.Intent.DNS == nil {
		return e.refuseLinuxOfflineRestore(ctx, scope, result, errors.Join(linuxnft.ErrLinuxDNSBinding, err))
	}
	if dns != nil {
		if err := linuxnft.ApplyLinuxDNS(ctx, dns.profile, dns.previous, dns.candidate, *record.Intent.DNS, e.restartLinuxStageDNS); err != nil {
			return e.refuseLinuxOfflineRestore(ctx, scope, result, err)
		}
	}
	// After the resolver change, any later failure must restore the prior
	// include before the fail-closed guard is installed.
	rollbackDNS := func(cause error) (LinuxOfflineRestoreResult, error) {
		if dns != nil {
			recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			err := linuxnft.RollbackPreparedLinuxDNS(recovery, dns.profile, dns.previous, dns.candidate,
				*record.Intent.DNS, e.restartLinuxStageDNS)
			cancel()
			cause = errors.Join(cause, err)
		}
		return e.refuseLinuxOfflineRestore(ctx, scope, result, cause)
	}
	active, err := linuxnft.ActivateRoutedStage(ctx, e.NFTPath, scope.TenantID, e.Leases, program, record.Intent.HoldID,
		record.Intent.BatchID, native, expiry)
	if err != nil {
		return rollbackDNS(err)
	}
	confirmed, err := linuxnft.ObserveRoutedActivation(ctx, e.NFTPath, scope.TenantID, e.Leases, program, record.Intent.BatchID)
	if err != nil || !confirmed.Prerouting.Installed || !confirmed.Forwarding.Installed {
		return rollbackDNS(errors.Join(ErrRoutedActivationUncertain, err))
	}
	if err := e.verifyLinuxActivationPaths(ctx, artifact, record.Intent); err != nil {
		return rollbackDNS(err)
	}
	if err := dns.verify(ctx); err != nil {
		return rollbackDNS(err)
	}
	if err := linuxnft.ConfirmRoutedGeneration(ctx, e.Leases, confirmed.Generation); err != nil {
		return rollbackDNS(err)
	}
	if active.Generation != confirmed.Generation {
		// The activation transaction already read the generation back; the
		// second observation proves no external writer interleaved.
		return rollbackDNS(ErrRoutedState)
	}
	result.State = "restored"
	result.GuardDigest, result.ClassifierDigest = confirmed.Forwarding.Digest, confirmed.Prerouting.Digest
	if err := e.writeLinuxOfflineRestoreMarker(journal, record, confirmed, key); err != nil {
		result.Error = err.Error()
		return result, err
	}
	return result, nil
}

// OfflineRestoreMarker returns the locally signed marker for an offline
// restore of this scope, if one is present and still valid.
func (e RoutedExecutor) OfflineRestoreMarker(scope domain.NodeRecoveryScope, key ed25519.PrivateKey) (linuxOfflineRestoreRecord, bool) {
	if len(key) != ed25519.PrivateKeySize {
		return linuxOfflineRestoreRecord{}, false
	}
	journal, err := openNodeJournalRaw(e.JournalDirectory)
	if err != nil {
		return linuxOfflineRestoreRecord{}, false
	}
	defer journal.close()
	return readLinuxOfflineRestoreMarker(journal, scope, key)
}

func readLinuxOfflineRestoreMarker(journal *nodeJournal, scope domain.NodeRecoveryScope,
	key ed25519.PrivateKey,
) (linuxOfflineRestoreRecord, bool) {
	var record linuxOfflineRestoreRecord
	found, err := journal.readRecord(linuxOfflineRestoreFile, routeStageJournalLimit, &record)
	if err != nil || !found || record.Schema != linuxOfflineRestoreSchema || record.Permit.Target.Scope != scope ||
		record.Permit.Target.Platform != string(compiler.RoutePlatformLinux) || !validJournalDigest(record.ReceiptDigest) ||
		!validJournalDigest(record.GuardDigest) || !validJournalDigest(record.ClassifierDigest) {
		return linuxOfflineRestoreRecord{}, false
	}
	permitDigest, err := routedDigest(record.Permit)
	if err != nil {
		return linuxOfflineRestoreRecord{}, false
	}
	payload, err := json.Marshal(linuxOfflineRestorePayload{Schema: record.Schema, PermitDigest: permitDigest,
		ReceiptDigest: record.ReceiptDigest, ObservedAt: record.ObservedAt, GuardDigest: record.GuardDigest,
		Classifier: record.ClassifierDigest})
	signature, err := base64.RawURLEncoding.Strict().DecodeString(record.Signature)
	if err != nil || !ed25519.Verify(key.Public().(ed25519.PublicKey), payload, signature) {
		return linuxOfflineRestoreRecord{}, false
	}
	return record, true
}

func (e RoutedExecutor) readLinuxOfflineActivation(journal *nodeJournal, scope domain.NodeRecoveryScope,
	key ed25519.PrivateKey,
) (linuxActivationRecord, compiler.StagedRouteNodeArtifact, error) {
	var empty linuxActivationRecord
	var absent compiler.StagedRouteNodeArtifact
	step := compiler.StagedRouteStepID(compiler.StagedRouteScope{
		RouteScope: compiler.RouteScope{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID}, Platform: compiler.RoutePlatformLinux,
	}, domain.ActivateIngress)
	if step == "" {
		return empty, absent, ErrJournal
	}
	file := linuxActivationFileForStep(step)
	cursor, hasCursor, err := readLinuxStageCursor(journal, key)
	if err != nil {
		return empty, absent, ErrJournal
	}
	if hasCursor {
		if cursor.Assignment.Scope != scope || cursor.Assignment.Platform != string(compiler.RoutePlatformLinux) {
			return empty, absent, ErrJournal
		}
		file = routeStageJournalFile("route-activate-", step, cursor.Assignment.Fence)
	}
	var hint linuxActivationRecord
	found, err := journal.readRecord(file, routeStageJournalLimit, &hint)
	if err != nil {
		return empty, absent, ErrJournal
	}
	if !found {
		return empty, absent, ErrLinuxOfflineNoArtifact
	}
	permit := hint.Intent.Permit
	if !e.acceptsLinuxActivation(permit, key) || permit.Target.Scope != scope || permit.Assignment.Scope != scope ||
		permit.Target.StepID != step || permit.Assignment.Platform != string(compiler.RoutePlatformLinux) {
		return empty, absent, ErrJournal
	}
	if hasCursor && cursor.Assignment != permit.Assignment {
		return empty, absent, ErrJournal
	}
	record, exists, artifact, err := e.readLinuxActivation(journal, file, permit, key)
	if err != nil || !exists {
		return empty, absent, ErrJournal
	}
	if record.Receipt == nil || record.Readback == nil || record.Compensated || record.Restoring || record.RetirementStarted {
		return empty, absent, ErrLinuxOfflineUnconfirmed
	}
	return record, artifact, nil
}

func (e RoutedExecutor) refuseLinuxOfflineRestore(ctx context.Context, scope domain.NodeRecoveryScope,
	result LinuxOfflineRestoreResult, cause error,
) (LinuxOfflineRestoreResult, error) {
	result.State = "refused"
	if errors.Is(cause, ErrLinuxOfflineNoArtifact) {
		result.State = "no-confirmed-artifact"
	}
	guardContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	guard, err := linuxnft.ActivateRoutedFailClosed(guardContext, e.NFTPath, scope.TenantID, e.Leases)
	if err == nil {
		result.FailClosed = true
		result.GuardDigest = guard.ForwardingDigest
	}
	result.Error = errors.Join(ErrLinuxOfflineRestore, cause, err).Error()
	return result, errors.Join(ErrLinuxOfflineRestore, cause, err)
}

func (e RoutedExecutor) restoreLinuxOfflineMesh(ctx context.Context, journal *nodeJournal, record linuxActivationRecord,
	artifact compiler.StagedRouteNodeArtifact,
) error {
	plan := artifact.Linux
	if plan == nil || len(plan.MeshEgress) == 0 {
		return nil
	}
	prerouting := e.Leases.Prerouting
	if e.MeshRoutePool == nil || !e.MeshRoutePool.Valid() ||
		!stageLeaseMatchesChain(prerouting, plan.Program.Prerouting) || !stageLeaseMatchesChain(e.Leases.Forwarding, plan.Program.Forwarding) {
		return linuxroute.ErrMeshLease
	}
	if len(plan.MeshReturn) != 0 {
		if err := e.observeLinuxMeshReturn(ctx, plan.MeshReturn); err != nil {
			return err
		}
	}
	permit := record.Intent.Permit
	wanted, file, err := meshEgressRecord(permit, plan, *e.MeshRoutePool)
	if err != nil {
		return err
	}
	var previous meshEgressJournal
	exists, err := journal.readRecord(file, routeStageJournalLimit, &previous)
	if err != nil || exists && previous != wanted {
		return errors.Join(ErrJournal, err)
	}
	issued, _ := time.Parse(time.RFC3339Nano, permit.IssuedAt)
	live := func(context.Context) error {
		_, _, err := compiler.VerifyStagedRoutePermit(record.Intent.Projection, permit, issued)
		return err
	}
	return linuxroute.InstallOwnedMeshEgress(ctx, prerouting.Device, prerouting.Inode, plan.Program, plan.MeshEgress,
		*e.MeshRoutePool, exists, func() error {
			if exists {
				return nil
			}
			return journal.writeRecord(file, routeStageJournalLimit, wanted)
		}, live)
}

func (e RoutedExecutor) writeLinuxOfflineRestoreMarker(journal *nodeJournal, record linuxActivationRecord,
	native linuxnft.RoutedNFTObservation, key ed25519.PrivateKey,
) error {
	receipt, err := record.Receipt.Digest()
	if err != nil {
		return err
	}
	marker := linuxOfflineRestoreRecord{Schema: linuxOfflineRestoreSchema, Permit: record.Intent.Permit,
		ReceiptDigest: receipt, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano),
		GuardDigest: native.Forwarding.Digest, ClassifierDigest: native.Prerouting.Digest}
	permitDigest, err := routedDigest(marker.Permit)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(linuxOfflineRestorePayload{Schema: marker.Schema, PermitDigest: permitDigest,
		ReceiptDigest: marker.ReceiptDigest, ObservedAt: marker.ObservedAt, GuardDigest: marker.GuardDigest,
		Classifier: marker.ClassifierDigest})
	if err != nil {
		return err
	}
	marker.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, payload))
	return journal.writeRecord(linuxOfflineRestoreFile, routeStageJournalLimit, marker)
}

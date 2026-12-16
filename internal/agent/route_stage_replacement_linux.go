//go:build linux

package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"slices"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

type linuxStageReplacement struct {
	Predecessor  domain.SignedRouteStageReceipt `json:"predecessor"`
	Takeover     *domain.SignedRouteTakeover    `json:"takeover,omitempty"`
	Before       linuxnft.RoutedStagePair       `json:"before"`
	Hold         linuxnft.RoutedStagePair       `json:"hold"`
	BeforeNative linuxnft.RoutedNFTObservation  `json:"beforeNative"`
}

type linuxStageCursor struct {
	Schema         string                      `json:"schemaVersion"`
	Assignment     domain.RouteStageAssignment `json:"assignment"`
	ProtectionStep string                      `json:"protectionStepId"`
	Signature      string                      `json:"signature,omitempty"`
}

const linuxStageCursorFile = "route-staged-current.json"
const linuxStageCursorSchema = "switchyard.linux-stage-current.v2"

func stagedLinuxAssignment(a domain.RouteStageAssignment) bool {
	return a.Valid() && (a.Fence == 1 && a.ExpectedRevision == 0 && a.PredecessorDigest == "" || a.PredecessorDigest != "")
}

func archiveLinuxStageActivation(journal *nodeJournal, record linuxActivationRecord) error {
	if record.Receipt == nil {
		return ErrJournal
	}
	digest, err := record.Receipt.Digest()
	if err != nil {
		return err
	}
	return writeStageArchive(journal, "route-activation-history-"+digest+".json", record)
}

func (e RoutedExecutor) linuxStagePredecessor(journal *nodeJournal, a domain.RouteStageAssignment, key ed25519.PrivateKey) (linuxActivationRecord, compiler.StagedRouteNodeArtifact, error) {
	var empty linuxActivationRecord
	var absent compiler.StagedRouteNodeArtifact
	file := "route-activation-history-" + a.PredecessorDigest + ".json"
	var hint linuxActivationRecord
	found, err := journal.readRecord(file, routeStageJournalLimit, &hint)
	if err != nil {
		return empty, absent, err
	}
	if !found {
		step := compiler.StagedRouteStepID(compiler.StagedRouteScope{RouteScope: compiler.RouteScope{NodeID: a.Scope.NodeID, NamespaceID: a.Scope.NamespaceID}, Platform: compiler.RoutePlatformLinux}, domain.ActivateIngress)
		file = linuxActivationFileForStep(step)
		found, err = journal.readRecord(file, routeStageJournalLimit, &hint)
	}
	if err != nil || !found {
		return empty, absent, errors.Join(ErrJournal, err)
	}
	previous, exists, artifact, err := e.readLinuxActivation(journal, file, hint.Intent.Permit, key)
	if err != nil || !exists || previous.Receipt == nil || verifyNativeStagePredecessor(journal, a, *previous.Receipt, key) != nil {
		return empty, absent, errors.Join(ErrJournal, err)
	}
	if err := archiveLinuxStageActivation(journal, previous); err != nil {
		return empty, absent, err
	}
	return previous, artifact, nil
}

func readLinuxStageCursor(journal *nodeJournal, key ed25519.PrivateKey) (linuxStageCursor, bool, error) {
	var cursor, empty linuxStageCursor
	found, err := journal.readRecord(linuxStageCursorFile, routeStageJournalLimit, &cursor)
	if err != nil || !found {
		return empty, found, err
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(cursor.Signature)
	cursor.Signature = ""
	encoded, encodeErr := json.Marshal(cursor)
	if err != nil || encodeErr != nil || cursor.Schema != linuxStageCursorSchema || cursor.Assignment.PredecessorDigest == "" ||
		!stagedLinuxAssignment(cursor.Assignment) || !validJournalDigest(cursor.ProtectionStep) || !ed25519.Verify(key.Public().(ed25519.PublicKey), encoded, signature) {
		return empty, false, ErrJournal
	}
	return cursor, true, nil
}

func writeLinuxStageCursor(journal *nodeJournal, permit domain.RouteStagePermit, key ed25519.PrivateKey) error {
	current, found, err := readLinuxStageCursor(journal, key)
	if err != nil || found && (current.Assignment.Fence > permit.Assignment.Fence ||
		current.Assignment.Fence == permit.Assignment.Fence && (current.Assignment != permit.Assignment || current.ProtectionStep != permit.Target.StepID)) {
		return errors.Join(ErrJournal, err)
	}
	cursor := linuxStageCursor{Schema: linuxStageCursorSchema, Assignment: permit.Assignment, ProtectionStep: permit.Target.StepID}
	encoded, err := json.Marshal(cursor)
	if err != nil {
		return err
	}
	cursor.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, encoded))
	return journal.writeRecord(linuxStageCursorFile, routeStageJournalLimit, cursor)
}

func (e RoutedExecutor) recordedLinuxStagePair(ctx context.Context, journal *nodeJournal, record linuxActivationRecord,
	program domain.LinuxRoutedProgram, key ed25519.PrivateKey,
) (linuxnft.RoutedStagePair, linuxnft.RoutedNFTObservation, error) {
	var empty linuxnft.RoutedStagePair
	pair := linuxnft.ActiveRoutedStagePair(program, record.Intent.BatchID)
	change, found, err := readLinuxGuardChange(journal, record, key)
	if err != nil {
		return empty, linuxnft.RoutedNFTObservation{}, err
	}
	if found {
		if change.Result == nil {
			return empty, linuxnft.RoutedNFTObservation{}, ErrRoutedActivationUncertain
		}
		if change.Intent.Change.Action == "protect" {
			held := program
			held.Routes, held.UnavailableEgresses, held.Selectors = nil, nil, nil
			pair = linuxnft.RoutedStagePair{Prerouting: held, Forwarding: held, ForwardingComment: "switchyard:protect:" + change.Intent.ToBatch}
		} else {
			pair = linuxnft.ActiveRoutedStagePair(program, change.Intent.ToBatch)
		}
	}
	native, expected, _, err := e.effectiveLinuxRouteGuard(ctx, journal, record, program, key)
	if err != nil || !expected.matches(native) || !native.Prerouting.Installed || !native.Forwarding.Installed {
		return empty, native, errors.Join(ErrRoutedActivationUncertain, err)
	}
	return pair, native, nil
}

func (e RoutedExecutor) replacementBefore(ctx context.Context, journal *nodeJournal, permit domain.RouteStagePermit,
	previous linuxActivationRecord, previousArtifact compiler.StagedRouteNodeArtifact, key ed25519.PrivateKey,
) (linuxnft.RoutedStagePair, linuxnft.RoutedNFTObservation, error) {
	var empty linuxnft.RoutedStagePair
	cursor, found, err := readLinuxStageCursor(journal, key)
	if err != nil {
		return empty, linuxnft.RoutedNFTObservation{}, err
	}
	if !found {
		return e.recordedLinuxStagePair(ctx, journal, previous, previousArtifact.Linux.EffectiveProgram(), key)
	}
	a, next := cursor.Assignment, permit.Assignment
	if a.Epoch != next.Epoch || a.AuthorityGeneration != next.AuthorityGeneration || a.AuthorityID != next.AuthorityID {
		if previous.Receipt == nil || a != previous.Receipt.Receipt.Permit.Assignment ||
			verifyNativeStagePredecessor(journal, next, *previous.Receipt, key) != nil {
			return empty, linuxnft.RoutedNFTObservation{}, domain.ErrRouteStagePermit
		}
		return e.recordedLinuxStagePair(ctx, journal, previous, previousArtifact.Linux.EffectiveProgram(), key)
	}
	if a.Fence >= next.Fence || a.Scope != next.Scope || a.Platform != next.Platform || a.AuthorityID != next.AuthorityID ||
		a.Epoch != next.Epoch || a.AuthorityGeneration != next.AuthorityGeneration || a.Release.ResourceID != next.Release.ResourceID || a.Release.Revision >= next.Release.Revision {
		return empty, linuxnft.RoutedNFTObservation{}, domain.ErrRouteStagePermit
	}
	hold, exists, err := e.readLinuxProtection(journal, routeStageJournalFile("route-protect-", cursor.ProtectionStep, a.Fence), a.Scope, key)
	if err != nil || !exists || hold.Attempt.Permit.Assignment != a || hold.Attempt.Replacement == nil {
		return empty, linuxnft.RoutedNFTObservation{}, errors.Join(ErrJournal, err)
	}
	step := compiler.StagedRouteStepID(compiler.StagedRouteScope{RouteScope: compiler.RouteScope{NodeID: a.Scope.NodeID, NamespaceID: a.Scope.NamespaceID}, Platform: compiler.RoutePlatformLinux}, domain.ActivateIngress)
	file := routeStageJournalFile("route-activate-", step, a.Fence)
	var hint linuxActivationRecord
	hasActivation, err := journal.readRecord(file, routeStageJournalLimit, &hint)
	if err != nil {
		return empty, linuxnft.RoutedNFTObservation{}, err
	}
	var activation linuxActivationRecord
	var artifact compiler.StagedRouteNodeArtifact
	if hasActivation {
		activation, exists, artifact, err = e.readLinuxActivation(journal, file, hint.Intent.Permit, key)
		if err != nil || !exists {
			return empty, linuxnft.RoutedNFTObservation{}, errors.Join(ErrJournal, err)
		}
	}
	ancestor := a.PredecessorDigest == next.PredecessorDigest
	if activation.Receipt != nil {
		digest, _ := activation.Receipt.Digest()
		if !ancestor && digest != next.PredecessorDigest {
			return empty, linuxnft.RoutedNFTObservation{}, ErrJournal
		}
		return e.recordedLinuxStagePair(ctx, journal, activation, artifact.Linux.EffectiveProgram(), key)
	}
	if !ancestor {
		return empty, linuxnft.RoutedNFTObservation{}, ErrJournal
	}
	// A signed pending batch is an owned pre-state for an explicitly newer
	// assignment. Its unacknowledged result must never fabricate confirmation.
	if hasActivation && !activation.Compensated {
		pair := linuxnft.ActiveRoutedStagePair(artifact.Linux.EffectiveProgram(), activation.Intent.BatchID)
		if native, err := linuxnft.ObserveRoutedStagePair(ctx, e.NFTPath, next.Scope.TenantID, e.Leases, pair); err == nil && native.Prerouting.Installed && native.Forwarding.Installed {
			return pair, native, nil
		}
	}
	replacement := hold.Attempt.Replacement
	if hold.Protected != nil {
		pair := replacement.Hold
		native, err := linuxnft.ObserveRoutedStagePair(ctx, e.NFTPath, next.Scope.TenantID, e.Leases, pair)
		if err == nil && native.Prerouting.Installed && native.Forwarding.Installed && native.Prerouting.Digest == hold.preroutingDigest() && native.Forwarding.Digest == hold.guardDigest() {
			return pair, native, nil
		}
	} else {
		pair := replacement.Before
		native, err := linuxnft.ObserveRoutedStagePair(ctx, e.NFTPath, next.Scope.TenantID, e.Leases, pair)
		if err == nil && native.Prerouting.Installed && native.Forwarding.Installed && native.Prerouting.Digest == replacement.BeforeNative.Prerouting.Digest && native.Forwarding.Digest == replacement.BeforeNative.Forwarding.Digest {
			return pair, native, nil
		}
	}
	return empty, linuxnft.RoutedNFTObservation{}, ErrRoutedActivationUncertain
}

func (e RoutedExecutor) newLinuxReplacement(ctx context.Context, journal *nodeJournal, permit domain.RouteStagePermit, target *compiler.LinuxStagedPlan,
	batch string, key ed25519.PrivateKey,
) (*linuxStageReplacement, error) {
	previous, artifact, err := e.linuxStagePredecessor(journal, permit.Assignment, key)
	if err != nil {
		return nil, err
	}
	before, native, err := e.replacementBefore(ctx, journal, permit, previous, artifact, key)
	if err != nil {
		return nil, errors.Join(ErrRoutedActivationUncertain, err)
	}
	preparation, ok := linuxReplacementProgram(target, artifact.Linux, native)
	if !ok {
		return nil, ErrRoutedActivationUncertain
	}
	preparation.Routes = routedTransitionPaths(&before.Forwarding, preparation.Routes)
	preparation.Routes = slices.DeleteFunc(preparation.Routes, func(route domain.LinuxRouteSelection) bool {
		return route.DNSSet != ""
	})
	guard, err := linuxnft.PrepareRoutedStageTransition(ctx, e.NFTPath, permit.Target.Scope.TenantID, e.Leases, before, preparation)
	if err != nil {
		return nil, err
	}
	takeover, err := nativeStageTakeover(journal, permit.Assignment, key)
	if err != nil {
		return nil, err
	}
	return &linuxStageReplacement{Predecessor: *previous.Receipt, Takeover: takeover, Before: before, Hold: linuxnft.TransitionRoutedStagePair(before, guard, batch), BeforeNative: native}, nil
}

func linuxReplacementProgram(target, predecessor *compiler.LinuxStagedPlan, native linuxnft.RoutedNFTObservation) (domain.LinuxRoutedProgram, bool) {
	program := target.EffectiveProgram()
	if native.Prerouting.Digest == program.Prerouting.BaseDigest && native.Forwarding.Digest == program.Forwarding.BaseDigest {
		return program, true
	}
	// Automatic mesh keeps its original namespace lease template. Rebase
	// only on the same template and the verified, signed predecessor pair.
	prior := predecessor.Program
	if len(target.MeshEgress) == 0 && !target.RetireMesh || len(predecessor.MeshEgress) == 0 && !predecessor.RetireMesh ||
		program.Prerouting != prior.Prerouting || program.Forwarding != prior.Forwarding {
		return domain.LinuxRoutedProgram{}, false
	}
	program.Prerouting.BaseDigest, program.Forwarding.BaseDigest = native.Prerouting.Digest, native.Forwarding.Digest
	return program, true
}

func (r linuxStageReplacement) valid(a domain.RouteStageAssignment, batch string, key ed25519.PrivateKey) bool {
	signer := domain.NodeRecoverySigner{Scope: a.Scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	err := a.VerifyPredecessor(r.Predecessor, signer)
	if r.Takeover != nil {
		err = a.VerifyTakeoverPredecessor(r.Predecessor, *r.Takeover, signer)
	}
	if err != nil || r.BeforeNative.Generation == 0 || !validJournalDigest(r.BeforeNative.Prerouting.Digest) || !validJournalDigest(r.BeforeNative.Forwarding.Digest) ||
		!reflect.DeepEqual(r.Before.Prerouting, r.Hold.Prerouting) || r.Before.PreroutingComment != r.Hold.PreroutingComment || r.Hold.ForwardingComment != "switchyard:transition:"+batch {
		return false
	}
	for _, p := range []domain.LinuxRoutedProgram{r.Before.Prerouting, r.Before.Forwarding, r.Hold.Prerouting, r.Hold.Forwarding} {
		if p.NodeID != a.Scope.NodeID || p.NamespaceID != a.Scope.NamespaceID || !p.GuardNextHop {
			return false
		}
	}
	return true
}

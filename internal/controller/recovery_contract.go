package controller

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/looplab/fsm"
	"switchyard/internal/domain"
)

var (
	ErrRecoveryInvalid  = errors.New("invalid recovery proposal")
	ErrRecoveryUnknown  = errors.New("recovery evidence is unknown")
	ErrRecoveryConflict = errors.New("recovery evidence conflicts")
	ErrRecoveryClosed   = errors.New("recovery transition not allowed")
)

var recoveryKinds = [...]domain.RecoveryEventKind{domain.RecoveryIsolated, domain.RecoveryFenceClosed, domain.RecoveryHeadAdvanced, domain.RecoveryReconciled, domain.RecoveryNodesVerified, domain.RecoveryPrepareOpen}
var recoveryPhases = [...]domain.RecoveryPhase{domain.RecoveryPending, domain.RecoveryWritersIsolated, domain.RecoveryClosed, domain.RecoveryNewHead, domain.RecoveryStateReconciled, domain.RecoveryNodesChecked, domain.RecoveryActivationProposed}

// NewRecoveryState creates a proposed recovery identity, not an authority
// record. The caller must independently enforce historical identity and epoch
// uniqueness, including across restore and concurrent controllers.
func NewRecoveryState(identity domain.RecoveryIdentity) (domain.RecoveryState, error) {
	if !validRecoveryIdentity(identity) {
		return domain.RecoveryState{}, ErrRecoveryInvalid
	}
	return domain.RecoveryState{Identity: identity, Phase: domain.RecoveryPending}, nil
}

// ProposeRecoveryStep evaluates a caller-supplied recovery log and evidence.
// It does not authenticate evidence or check the live fence, head, PostgreSQL,
// node receipts or credentials. The executor must verify them independently,
// ensure old writers cannot reach the authority or nodes, and apply the exact
// Before comparison together with head/fence preconditions atomically or via
// equivalent exclusion. A recovery artifact is not one-time merely because it
// is signed: its consumption requires independent anti-rollback authority.
// Any missing, stale, unauthenticated or uncertain evidence leaves writes and
// old idempotency outcomes closed. Node receipts do not authenticate callers.
// Record digests detect internal changes only, not a fully rewritten history;
// external authentication and an independently anchored authority remain required.
func ProposeRecoveryStep(before domain.RecoveryState, event domain.RecoveryEvent) (domain.RecoveryProposal, error) {
	if err := validateRecoveryState(before); err != nil {
		return domain.RecoveryProposal{}, err
	}
	if event.Identity != before.Identity {
		return domain.RecoveryProposal{}, ErrRecoveryConflict
	}
	if before.Count > 0 && event.Kind == before.Events[before.Count-1].Kind {
		if event != before.Events[before.Count-1] {
			return domain.RecoveryProposal{}, ErrRecoveryConflict
		}
		return domain.RecoveryProposal{Before: before, After: before, AlreadyRecorded: true}, nil
	}
	if int(before.Count) >= len(recoveryKinds) || event.Kind != recoveryKinds[before.Count] {
		return domain.RecoveryProposal{}, ErrRecoveryClosed
	}
	if err := validateRecoveryEvent(before, event); err != nil {
		return domain.RecoveryProposal{}, err
	}
	machine := fsm.NewFSM(string(before.Phase), fsm.Events{
		{Name: string(domain.RecoveryIsolated), Src: []string{string(domain.RecoveryPending)}, Dst: string(domain.RecoveryWritersIsolated)},
		{Name: string(domain.RecoveryFenceClosed), Src: []string{string(domain.RecoveryWritersIsolated)}, Dst: string(domain.RecoveryClosed)},
		{Name: string(domain.RecoveryHeadAdvanced), Src: []string{string(domain.RecoveryClosed)}, Dst: string(domain.RecoveryNewHead)},
		{Name: string(domain.RecoveryReconciled), Src: []string{string(domain.RecoveryNewHead)}, Dst: string(domain.RecoveryStateReconciled)},
		{Name: string(domain.RecoveryNodesVerified), Src: []string{string(domain.RecoveryStateReconciled)}, Dst: string(domain.RecoveryNodesChecked)},
		{Name: string(domain.RecoveryPrepareOpen), Src: []string{string(domain.RecoveryNodesChecked)}, Dst: string(domain.RecoveryActivationProposed)},
	}, fsm.Callbacks{})
	if err := machine.Event(context.Background(), string(event.Kind)); err != nil {
		return domain.RecoveryProposal{}, ErrRecoveryClosed
	}
	after := before
	previous := ""
	if after.Count > 0 {
		previous = after.RecordDigests[after.Count-1]
	}
	after.Events[after.Count] = event
	after.RecordDigests[after.Count] = recoveryRecordDigest(previous, event)
	after.Count++
	after.Phase = domain.RecoveryPhase(machine.Current())
	return domain.RecoveryProposal{Before: before, After: after}, nil
}

func validateRecoveryState(state domain.RecoveryState) error {
	if !validRecoveryIdentity(state.Identity) || int(state.Count) > len(recoveryKinds) || state.Phase != recoveryPhases[state.Count] {
		return ErrRecoveryInvalid
	}
	partial := domain.RecoveryState{Identity: state.Identity, Phase: domain.RecoveryPending}
	for i, event := range state.Events {
		if i >= int(state.Count) {
			if event != (domain.RecoveryEvent{}) || state.RecordDigests[i] != "" {
				return ErrRecoveryInvalid
			}
			continue
		}
		if event.Identity != state.Identity || event.Kind != recoveryKinds[i] {
			return ErrRecoveryInvalid
		}
		if err := validateRecoveryEvent(partial, event); err != nil {
			return ErrRecoveryInvalid
		}
		previous := ""
		if i > 0 {
			previous = partial.RecordDigests[i-1]
		}
		if state.RecordDigests[i] != recoveryRecordDigest(previous, event) {
			return ErrRecoveryInvalid
		}
		partial.Events[i] = event
		partial.RecordDigests[i] = state.RecordDigests[i]
		partial.Count++
		partial.Phase = recoveryPhases[partial.Count]
	}
	return nil
}

func validateRecoveryEvent(before domain.RecoveryState, event domain.RecoveryEvent) error {
	p := event.Proof
	if !recoveryIdentifier(p.Issuer) || !recoveryIdentifier(p.RecordID) || p.Revision == 0 || !isSHA256(p.Digest) {
		return ErrRecoveryUnknown
	}
	if before.Count == 0 {
		if p.PreviousDigest != "" {
			return ErrRecoveryConflict
		}
	} else if p.PreviousDigest != before.Events[before.Count-1].Proof.Digest {
		return ErrRecoveryConflict
	}
	for i := 0; i < int(before.Count); i++ {
		if before.Events[i].Proof.Digest == p.Digest || (before.Events[i].Proof.Issuer == p.Issuer && before.Events[i].Proof.RecordID == p.RecordID) {
			return ErrRecoveryConflict
		}
	}
	emptyHeads := event.HeadBefore == (domain.RecoveryHead{}) && event.HeadAfter == (domain.RecoveryHead{})
	emptyReconciliation := event.Reconciliation == (domain.RecoveryReconciliation{})
	switch event.Kind {
	case domain.RecoveryIsolated, domain.RecoveryFenceClosed, domain.RecoveryPrepareOpen:
		if !emptyHeads || !emptyReconciliation || event.ConfirmedNodeManifestDigest != "" {
			return ErrRecoveryInvalid
		}
	case domain.RecoveryHeadAdvanced:
		if !emptyReconciliation || event.ConfirmedNodeManifestDigest != "" {
			return ErrRecoveryInvalid
		}
		old, next := event.HeadBefore, event.HeadAfter
		if p.Issuer != before.Identity.AuthorityID || old.AuthorityID != before.Identity.AuthorityID || next.AuthorityID != old.AuthorityID || old.Epoch != before.Identity.PreviousEpoch || next.Epoch != before.Identity.NextEpoch {
			return ErrRecoveryConflict
		}
		if old.Revision == 0 || next.Revision <= old.Revision || !isSHA256(old.Digest) || !isSHA256(next.Digest) || old.Digest == next.Digest || p.Revision != next.Revision || p.Digest != next.Digest {
			return ErrRecoveryUnknown
		}
	case domain.RecoveryReconciled:
		if !emptyHeads || event.ConfirmedNodeManifestDigest != "" {
			return ErrRecoveryInvalid
		}
		r := event.Reconciliation
		if r.HistoryState != domain.RecoveryHistoryComplete || !isSHA256(r.IntentDigest) || !isSHA256(r.AuthorizationDigest) || !isSHA256(r.PolicyDigest) || !isSHA256(r.HistoryDigest) || !isSHA256(r.NodeManifestDigest) {
			return ErrRecoveryUnknown
		}
	case domain.RecoveryNodesVerified:
		if !emptyHeads || !emptyReconciliation {
			return ErrRecoveryInvalid
		}
		if !isSHA256(event.ConfirmedNodeManifestDigest) {
			return ErrRecoveryUnknown
		}
		if event.ConfirmedNodeManifestDigest != before.Events[3].Reconciliation.NodeManifestDigest {
			return ErrRecoveryConflict
		}
	default:
		return ErrRecoveryInvalid
	}
	return nil
}

func validRecoveryIdentity(i domain.RecoveryIdentity) bool {
	return recoveryIdentifier(i.TenantID) && recoveryIdentifier(i.RecoveryID) && recoveryIdentifier(i.AuthorityID) && recoveryIdentifier(i.PreviousEpoch) && recoveryIdentifier(i.NextEpoch) && i.PreviousEpoch != i.NextEpoch
}

func recoveryIdentifier(s string) bool {
	if s == "" || len(s) > 1024 || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// recoveryRecordDigest v1 uses a domain-separated, length-prefixed encoding.
// The explicit field list is part of the format and is covered by tests.
// Digest chaining is unkeyed and must not be used to authenticate evidence.
func recoveryRecordDigest(previous string, e domain.RecoveryEvent) string {
	h := sha256.New()
	for _, value := range []string{
		"switchyard.recovery.record.v1", previous,
		e.Identity.TenantID, e.Identity.RecoveryID, e.Identity.AuthorityID,
		e.Identity.PreviousEpoch, e.Identity.NextEpoch, string(e.Kind),
		e.Proof.Issuer, e.Proof.RecordID, e.Proof.Digest, e.Proof.PreviousDigest,
	} {
		recoveryHashString(h, value)
	}
	recoveryHashUint(h, e.Proof.Revision)
	for _, head := range []domain.RecoveryHead{e.HeadBefore, e.HeadAfter} {
		recoveryHashString(h, head.AuthorityID)
		recoveryHashString(h, head.Epoch)
		recoveryHashString(h, head.Digest)
		recoveryHashUint(h, head.Revision)
	}
	r := e.Reconciliation
	for _, value := range []string{r.IntentDigest, r.AuthorizationDigest, r.PolicyDigest, string(r.HistoryState), r.HistoryDigest, r.NodeManifestDigest, e.ConfirmedNodeManifestDigest} {
		recoveryHashString(h, value)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func recoveryHashString(h hash.Hash, value string) {
	recoveryHashUint(h, uint64(len(value)))
	_, _ = h.Write([]byte(value))
}

func recoveryHashUint(h hash.Hash, value uint64) {
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], value)
	_, _ = h.Write(encoded[:])
}

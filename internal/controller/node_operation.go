package controller

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/looplab/fsm"
	"switchyard/internal/domain"
)

var (
	ErrNodeOperationInvalid  = errors.New("invalid node operation")
	ErrNodeOperationConflict = errors.New("node operation identity conflict")
	ErrNodeOperationClosed   = errors.New("node operation transition not allowed")
)

// ProposeNodeOperation is pure transition assessment only. Neither input is
// authenticated by this function: callers must verify operation provenance,
// node receipts, dependencies, platform readback and authorization before
// using a proposal. In particular, NodeVerified and its digest do not prove
// successful verification. The caller must atomically compare Before and the
// independently trusted authority epoch/fence before writing or exposing a
// replay; a conflict or unknown result requires reconciliation. This function
// does not execute plans, persist state, or establish crash/fencing safety.
// Input operation IDs must be globally unique within their tenant, enforced
// by a durable authority, not inferred from this one snapshot.
func ProposeNodeOperation(before domain.NodeOperation, event domain.NodeOperationEvent) (domain.NodeOperationProposal, error) {
	if !validNodeOperation(before) || !validNodeIdentity(event.Identity) || !validNodeEvent(event) {
		return domain.NodeOperationProposal{}, ErrNodeOperationInvalid
	}
	if before.Identity != event.Identity {
		return domain.NodeOperationProposal{}, ErrNodeOperationConflict
	}
	if before.Phase == domain.NodeOperationConfirmed && event.Kind == domain.NodeVerified {
		if before.VerificationDigest != event.VerificationDigest {
			return domain.NodeOperationProposal{}, ErrNodeOperationConflict
		}
		return domain.NodeOperationProposal{Before: before, After: before, AlreadyConfirmed: true}, nil
	}
	states := fsm.Events{
		{Name: string(domain.NodeStartPreparing), Src: []string{string(domain.NodeOperationQueued)}, Dst: string(domain.NodeOperationPreparing)},
		{Name: string(domain.NodePrepared), Src: []string{string(domain.NodeOperationPreparing)}, Dst: string(domain.NodeOperationPrepared)},
		{Name: string(domain.NodeStartActivating), Src: []string{string(domain.NodeOperationPrepared)}, Dst: string(domain.NodeOperationActivating)},
		{Name: string(domain.NodeActivated), Src: []string{string(domain.NodeOperationActivating)}, Dst: string(domain.NodeOperationVerifying)},
		{Name: string(domain.NodeVerified), Src: []string{string(domain.NodeOperationVerifying)}, Dst: string(domain.NodeOperationConfirmed)},
		{Name: string(domain.NodePrepareFailed), Src: []string{string(domain.NodeOperationQueued), string(domain.NodeOperationPreparing)}, Dst: string(domain.NodeOperationFailed)},
		{Name: string(domain.NodeOutcomeUnknown), Src: []string{string(domain.NodeOperationPreparing), string(domain.NodeOperationPrepared), string(domain.NodeOperationActivating), string(domain.NodeOperationVerifying)}, Dst: string(domain.NodeOperationUncertain)},
		{Name: string(domain.NodeConflict), Src: []string{string(domain.NodeOperationQueued), string(domain.NodeOperationPreparing), string(domain.NodeOperationPrepared), string(domain.NodeOperationActivating), string(domain.NodeOperationVerifying)}, Dst: string(domain.NodeOperationConflicted)},
	}
	machine := fsm.NewFSM(string(before.Phase), states, fsm.Callbacks{})
	if err := machine.Event(context.Background(), string(event.Kind)); err != nil {
		return domain.NodeOperationProposal{}, ErrNodeOperationClosed
	}
	after := before
	after.Phase = domain.NodeOperationPhase(machine.Current())
	if event.Kind == domain.NodeVerified {
		after.VerificationDigest = event.VerificationDigest
	}
	return domain.NodeOperationProposal{Before: before, After: after}, nil
}

func validNodeOperation(v domain.NodeOperation) bool {
	if !validNodeIdentity(v.Identity) {
		return false
	}
	switch v.Phase {
	case domain.NodeOperationQueued, domain.NodeOperationPreparing, domain.NodeOperationPrepared, domain.NodeOperationActivating, domain.NodeOperationVerifying, domain.NodeOperationFailed, domain.NodeOperationUncertain, domain.NodeOperationConflicted:
		return v.VerificationDigest == ""
	case domain.NodeOperationConfirmed:
		return validNodeDigest(v.VerificationDigest)
	default:
		return false
	}
}

func validNodeEvent(event domain.NodeOperationEvent) bool {
	switch event.Kind {
	case domain.NodeVerified:
		return validNodeDigest(event.VerificationDigest)
	case domain.NodeStartPreparing, domain.NodePrepared, domain.NodeStartActivating, domain.NodeActivated, domain.NodePrepareFailed, domain.NodeOutcomeUnknown, domain.NodeConflict:
		return event.VerificationDigest == ""
	default:
		return false
	}
}

func validNodeIdentity(v domain.NodeOperationIdentity) bool {
	for _, id := range []string{v.TenantID, v.NodeID, v.OperationID, v.AuthorityEpoch} {
		if id == "" || len(id) > 1024 || !utf8.ValidString(id) || strings.TrimSpace(id) != id {
			return false
		}
		for _, r := range id {
			if unicode.IsControl(r) {
				return false
			}
		}
	}
	return v.NodeFence > 0 && v.TargetRevision > v.ExpectedCurrentRevision && validNodeDigest(v.PlanHash)
}

func validNodeDigest(digest string) bool {
	if len(digest) != 64 || digest != strings.ToLower(digest) {
		return false
	}
	_, err := hex.DecodeString(digest)
	return err == nil
}

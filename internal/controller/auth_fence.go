package controller

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"

	"switchyard/internal/domain"
)

var (
	ErrFenceInvalid  = errors.New("invalid authorization fence")
	ErrFenceClosed   = errors.New("authorization fence is closed")
	ErrFenceConflict = errors.New("authorization fence operation conflict")
	ErrFenceUnknown  = errors.New("authorization fence evidence unknown")
)

// These functions are pure assessments. The caller must authenticate and
// verify all prepared, applied and authorization evidence; ensure all writers
// respect the fence; and enforce tenant-wide historical operation ID
// uniqueness using a durable immutable ledger. It must atomically compare the
// returned fence and trusted epoch preconditions (or an equivalent atomic
// fence) before writing a proposal or returning a retry result. Any failed or
// unknown comparison requires reread and reassessment. The caller must also
// ensure the verified PostgreSQL snapshot cannot change outside this fenced
// protocol between evidence verification and activation. No function here
// verifies a digest, performs a transaction, or establishes recovery trust.

// BeginAuthChange proposes active -> transition for an already prepared,
// verified immutable operation. The transition blocks use of authorization.
func BeginAuthChange(observed domain.ObservedAuthFence, epoch domain.TrustedAuthEpoch, prepared domain.AuthPreparedChange) (domain.AuthFenceProposal, error) {
	preconditions, err := checkFence(observed, epoch)
	if err != nil {
		return domain.AuthFenceProposal{}, err
	}
	if !prepared.Verified {
		return domain.AuthFenceProposal{}, ErrFenceUnknown
	}
	if prepared.TenantID != observed.Fence.TenantID || prepared.AuthorityEpoch != observed.Fence.AuthorityEpoch {
		return domain.AuthFenceProposal{}, ErrFenceConflict
	}
	op := prepared.Operation
	if err := validateFenceOperation(op); err != nil {
		return domain.AuthFenceProposal{}, err
	}
	f := observed.Fence
	if f.Operation.ID == op.ID && f.Operation != op {
		return domain.AuthFenceProposal{}, ErrFenceConflict
	}
	if f.Operation == op {
		switch f.Phase {
		case domain.AuthFenceTransition:
			return fenceNoop(domain.AuthFenceAlreadyTransition, preconditions), nil
		case domain.AuthFenceAppliedVerified:
			return fenceNoop(domain.AuthFenceAlreadyVerified, preconditions), nil
		case domain.AuthFenceActive:
			return fenceNoop(domain.AuthFenceAlreadyActive, preconditions), nil
		}
	}
	if f.Phase != domain.AuthFenceActive {
		return domain.AuthFenceProposal{}, ErrFenceClosed
	}
	if op.BaseGeneration != f.Generation || op.BaseSnapshot != f.Snapshot || f.Generation == math.MaxUint64 {
		return domain.AuthFenceProposal{}, ErrFenceConflict
	}
	f.Phase = domain.AuthFenceTransition
	f.Generation++
	f.Operation = op
	return fenceAdvance(f, preconditions), nil
}

// RecordAuthApplied proposes transition -> applied-verified after the caller
// has verified the exact PostgreSQL operation and full authorization snapshot.
// The proposed state remains closed to intent writes and replay reads.
func RecordAuthApplied(observed domain.ObservedAuthFence, epoch domain.TrustedAuthEpoch, evidence domain.AuthAppliedEvidence) (domain.AuthFenceProposal, error) {
	preconditions, err := checkFence(observed, epoch)
	if err != nil {
		return domain.AuthFenceProposal{}, err
	}
	if err := validateAppliedEvidence(observed.Fence, evidence); err != nil {
		return domain.AuthFenceProposal{}, err
	}
	f := observed.Fence
	switch f.Phase {
	case domain.AuthFenceTransition:
		f.Phase = domain.AuthFenceAppliedVerified
		f.Snapshot = evidence.Snapshot
		return fenceAdvance(f, preconditions), nil
	case domain.AuthFenceAppliedVerified:
		if f.Snapshot != evidence.Snapshot {
			return domain.AuthFenceProposal{}, ErrFenceConflict
		}
		return fenceNoop(domain.AuthFenceAlreadyVerified, preconditions), nil
	case domain.AuthFenceActive:
		if f.Snapshot != evidence.Snapshot {
			return domain.AuthFenceProposal{}, ErrFenceConflict
		}
		return fenceNoop(domain.AuthFenceAlreadyActive, preconditions), nil
	default:
		return domain.AuthFenceProposal{}, ErrFenceInvalid
	}
}

// ActivateAuthFence proposes applied-verified -> active only after the caller
// revalidates the same applied evidence against the still-fenced PostgreSQL
// state. A transition phase or unknown evidence can never activate.
func ActivateAuthFence(observed domain.ObservedAuthFence, epoch domain.TrustedAuthEpoch, evidence domain.AuthAppliedEvidence) (domain.AuthFenceProposal, error) {
	preconditions, err := checkFence(observed, epoch)
	if err != nil {
		return domain.AuthFenceProposal{}, err
	}
	if err := validateAppliedEvidence(observed.Fence, evidence); err != nil {
		return domain.AuthFenceProposal{}, err
	}
	f := observed.Fence
	if f.Phase == domain.AuthFenceTransition {
		return domain.AuthFenceProposal{}, ErrFenceClosed
	}
	if f.Snapshot != evidence.Snapshot {
		return domain.AuthFenceProposal{}, ErrFenceConflict
	}
	if f.Phase == domain.AuthFenceActive {
		return fenceNoop(domain.AuthFenceAlreadyActive, preconditions), nil
	}
	f.Phase = domain.AuthFenceActive
	return fenceAdvance(f, preconditions), nil
}

// AuthorizeFenceUse supplies preconditions for an intent write or idempotent
// result read only for a caller-verified allow decision against the exact
// active snapshot and requested actor, resource and operation. The caller must
// bind the actor to the authenticated principal and compare preconditions in
// the same authority transaction; this is not authentication.
func AuthorizeFenceUse(observed domain.ObservedAuthFence, epoch domain.TrustedAuthEpoch, request domain.AuthUseRequest, decision domain.AuthDecisionEvidence) (domain.AuthFencePreconditions, error) {
	preconditions, err := CheckActiveAuthFence(observed, epoch)
	if err != nil {
		return domain.AuthFencePreconditions{}, err
	}
	if strings.TrimSpace(request.TenantID) == "" || strings.TrimSpace(request.ActorID) == "" || strings.TrimSpace(request.ResourceID) == "" || strings.TrimSpace(request.Operation) == "" {
		return domain.AuthFencePreconditions{}, ErrFenceInvalid
	}
	if !decision.Verified || !decision.Allowed {
		return domain.AuthFencePreconditions{}, ErrFenceUnknown
	}
	if request.TenantID != observed.Fence.TenantID || decision.TenantID != request.TenantID || decision.ActorID != request.ActorID || decision.ResourceID != request.ResourceID || decision.Operation != request.Operation || decision.AuthorityEpoch != observed.Fence.AuthorityEpoch || decision.Generation != observed.Fence.Generation || decision.Snapshot != observed.Fence.Snapshot {
		return domain.AuthFencePreconditions{}, ErrFenceConflict
	}
	return preconditions, nil
}

// CheckActiveAuthFence verifies the shape and consistency of the supplied active
// fence. The caller must obtain both inputs from their trusted authorities.
func CheckActiveAuthFence(observed domain.ObservedAuthFence, epoch domain.TrustedAuthEpoch) (domain.AuthFencePreconditions, error) {
	preconditions, err := checkFence(observed, epoch)
	if err != nil {
		return domain.AuthFencePreconditions{}, err
	}
	if observed.Fence.Phase != domain.AuthFenceActive {
		return domain.AuthFencePreconditions{}, ErrFenceClosed
	}
	return preconditions, nil
}

func checkFence(observed domain.ObservedAuthFence, epoch domain.TrustedAuthEpoch) (domain.AuthFencePreconditions, error) {
	f := observed.Fence
	if strings.TrimSpace(f.TenantID) == "" || strings.TrimSpace(f.AuthorityEpoch) == "" || f.Generation == 0 || observed.Revision == 0 {
		return domain.AuthFencePreconditions{}, ErrFenceInvalid
	}
	if strings.TrimSpace(epoch.TenantID) == "" || strings.TrimSpace(epoch.Epoch) == "" || epoch.Revision == 0 {
		return domain.AuthFencePreconditions{}, ErrFenceUnknown
	}
	if epoch.TenantID != f.TenantID || epoch.Epoch != f.AuthorityEpoch {
		return domain.AuthFencePreconditions{}, ErrFenceConflict
	}
	if err := validateAuthSnapshot(f.Snapshot); err != nil {
		return domain.AuthFencePreconditions{}, err
	}
	if f.Operation == (domain.AuthFenceOperation{}) {
		if f.Phase != domain.AuthFenceActive {
			return domain.AuthFencePreconditions{}, ErrFenceInvalid
		}
	} else {
		if err := validateFenceOperation(f.Operation); err != nil {
			return domain.AuthFencePreconditions{}, err
		}
		if f.Operation.BaseGeneration == math.MaxUint64 || f.Generation != f.Operation.BaseGeneration+1 {
			return domain.AuthFencePreconditions{}, ErrFenceInvalid
		}
		if f.Phase == domain.AuthFenceTransition && f.Snapshot != f.Operation.BaseSnapshot {
			return domain.AuthFencePreconditions{}, ErrFenceInvalid
		}
		if (f.Phase == domain.AuthFenceActive || f.Phase == domain.AuthFenceAppliedVerified) && f.Snapshot.PGRevision <= f.Operation.BaseSnapshot.PGRevision {
			return domain.AuthFencePreconditions{}, ErrFenceInvalid
		}
	}
	switch f.Phase {
	case domain.AuthFenceActive, domain.AuthFenceTransition, domain.AuthFenceAppliedVerified:
	default:
		return domain.AuthFencePreconditions{}, ErrFenceInvalid
	}
	return domain.AuthFencePreconditions{TenantID: f.TenantID, AuthorityEpoch: f.AuthorityEpoch, FenceRevision: observed.Revision, EpochRevision: epoch.Revision}, nil
}

func validateFenceOperation(op domain.AuthFenceOperation) error {
	if strings.TrimSpace(op.ID) == "" || !isSHA256(op.ChangeDigest) || op.BaseGeneration == 0 || op.PreparationRevision == 0 {
		return ErrFenceInvalid
	}
	return validateAuthSnapshot(op.BaseSnapshot)
}

func validateAuthSnapshot(snapshot domain.AuthSnapshot) error {
	if snapshot.PGRevision == 0 || !isSHA256(snapshot.StateDigest) || strings.TrimSpace(snapshot.PolicyVersion) == "" || !isSHA256(snapshot.PolicyDigest) {
		return fmt.Errorf("%w: snapshot requires PostgreSQL revision, state digest and policy version/digest", ErrFenceInvalid)
	}
	return nil
}

func validateAppliedEvidence(f domain.AuthFence, evidence domain.AuthAppliedEvidence) error {
	if !evidence.Verified {
		return ErrFenceUnknown
	}
	if evidence.TenantID != f.TenantID || evidence.AuthorityEpoch != f.AuthorityEpoch || evidence.Generation != f.Generation || evidence.Operation != f.Operation || f.Operation == (domain.AuthFenceOperation{}) {
		return ErrFenceConflict
	}
	if err := validateAuthSnapshot(evidence.Snapshot); err != nil {
		return err
	}
	if evidence.Snapshot.PGRevision <= f.Operation.BaseSnapshot.PGRevision {
		return ErrFenceConflict
	}
	return nil
}

func isSHA256(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func fenceAdvance(fence domain.AuthFence, preconditions domain.AuthFencePreconditions) domain.AuthFenceProposal {
	return domain.AuthFenceProposal{Disposition: domain.AuthFenceAdvance, Next: &fence, Preconditions: preconditions}
}

func fenceNoop(disposition domain.AuthFenceDisposition, preconditions domain.AuthFencePreconditions) domain.AuthFenceProposal {
	return domain.AuthFenceProposal{Disposition: disposition, Preconditions: preconditions}
}

// Package controller contains application logic behind the control API.
package controller

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"strings"

	"switchyard/internal/domain"
)

var (
	ErrInvalidRequest       = errors.New("invalid commit request")
	ErrForbidden            = errors.New("commit not authorized")
	ErrAuthorizationUnknown = errors.New("commit authorization unknown")
	ErrAuthorizationChanged = errors.New("commit authorization changed")
	ErrRevisionConflict     = errors.New("expected revision conflict")
	ErrIdempotencyConflict  = errors.New("idempotency key conflict")
	ErrOutcomeUnknown       = errors.New("commit outcome unknown")
)

// Precondition distinguishes creation from an update against a known revision.
type Precondition string

const (
	CreateIfAbsent Precondition = "create-if-absent"
	UpdateRevision Precondition = "update-revision"
)

// CommitRequest is a proposed intent change, not an installation request.
// The caller must not mutate Content while Submit is reading it. RequestID is
// transport/audit metadata and may differ between retries with the same key.
type CommitRequest struct {
	TenantID         string
	ResourceID       string
	ActorID          string
	RequestID        string
	IdempotencyKey   string
	Precondition     Precondition
	ExpectedRevision uint64
	Content          []byte
}

// CommitResult identifies the immutable version and its durable work item.
type CommitResult struct {
	Revision uint64
	WorkID   string
}

// CommitAuthorization contains the trusted inputs for one scoped allow
// decision. Verified is not a credential: the authorizer must authenticate the
// decision and establish that its snapshot and epoch are current.
type CommitAuthorization struct {
	Fence    domain.ObservedAuthFence
	Epoch    domain.TrustedAuthEpoch
	Decision domain.AuthDecisionEvidence
}

// Authorizer checks the authenticated actor's right to commit for the given
// tenant and resource against the exact authorization snapshot. Return
// ErrForbidden for a known denial and another error when unknown. The service
// checks all grant inputs and reauthorizes after a rejected fence.
type Authorizer interface {
	AuthorizeCommit(ctx context.Context, actorID, tenantID, resourceID string) (CommitAuthorization, error)
}

// CommitIntentOperation is the authorization action for this intent mutation.
const CommitIntentOperation = "commit-intent"

// AtomicCommit is passed only after authorization and server-side digesting.
// Digest covers actor, tenant, resource, precondition, revision and content;
// RequestID is excluded so a transport retry may carry a new request ID.
type AtomicCommit struct {
	TenantID           string
	ResourceID         string
	ActorID            string
	RequestID          string
	IdempotencyKey     string
	Precondition       Precondition
	ExpectedRevision   uint64
	AuthorizationFence domain.AuthFencePreconditions
	Digest             [sha256.Size]byte
	Content            []byte
}

// CommitStore must implement the operation as one linearizable transaction in
// the network-intent authority. Before returning a replay or writing anything,
// it must atomically compare AuthorizationFence against the authoritative
// active tenant fence and independently trusted epoch. A changed or
// missing authorization state returns ErrAuthorizationChanged and no write or
// prior result. The authorization state must share the transaction boundary or
// have an equivalent atomic fence; absent that guarantee, do not wire this
// interface to a production authority. In particular, an epoch restored from
// the same backup is not an independent trust root and cannot prevent ABA.
//
// Idempotency keys are scoped to the tenant. After checking authorization it
// must return the original result for an existing same-key/same-digest
// record, or ErrIdempotencyConflict for a different digest, independently of
// the current resource revision. For a new key it must compare the specified
// create/update precondition and return ErrRevisionConflict if it fails.
//
// On success it atomically persists the intent version and current pointer,
// idempotency record with the exact result, durable work item, and publication
// audit facts. An error for which commit cannot be excluded must be reported as
// ErrOutcomeUnknown; callers must retry the same key, not assume rollback. A
// failed transaction must not leave any of those writes partially visible.
// ErrInvalidRequest may be returned only when the authority can establish that
// the request did not commit; if a commit cannot be excluded, return
// ErrOutcomeUnknown instead. Do not mix invalid with an uncertain outcome.
// This interface alone does not implement storage, authorization or etcd.
type CommitStore interface {
	CommitIntent(ctx context.Context, request AtomicCommit) (CommitResult, error)
}

type CommitService struct {
	store      CommitStore
	authorizer Authorizer
}

func NewCommitService(store CommitStore, authorizer Authorizer) (*CommitService, error) {
	if store == nil || authorizer == nil {
		return nil, fmt.Errorf("store and authorizer are required")
	}
	return &CommitService{store: store, authorizer: authorizer}, nil
}

// Submit authorizes a change, freezes its content, computes its digest, and
// delegates the complete transaction to the authority. The caller must bind
// ActorID to authenticated identity and validate the intended content before
// calling. This function does not install a plan or validate intent semantics.
// It does not yet bind the change to a previously previewed planHash.
func (s *CommitService) Submit(ctx context.Context, request CommitRequest) (CommitResult, error) {
	if strings.TrimSpace(request.TenantID) == "" || strings.TrimSpace(request.ResourceID) == "" || strings.TrimSpace(request.ActorID) == "" || strings.TrimSpace(request.RequestID) == "" || strings.TrimSpace(request.IdempotencyKey) == "" || len(request.Content) == 0 {
		return CommitResult{}, ErrInvalidRequest
	}
	switch request.Precondition {
	case CreateIfAbsent:
		if request.ExpectedRevision != 0 {
			return CommitResult{}, ErrInvalidRequest
		}
	case UpdateRevision:
		if request.ExpectedRevision == 0 {
			return CommitResult{}, ErrInvalidRequest
		}
	default:
		return CommitResult{}, ErrInvalidRequest
	}
	content := append([]byte(nil), request.Content...)
	transaction := AtomicCommit{
		TenantID: request.TenantID, ResourceID: request.ResourceID, ActorID: request.ActorID,
		RequestID: request.RequestID, IdempotencyKey: request.IdempotencyKey,
		Precondition: request.Precondition, ExpectedRevision: request.ExpectedRevision, Content: content,
	}
	transaction.Digest = commitDigest(transaction)
	// Retry only a conclusively rejected authorization fence, never an
	// uncertain transaction. Bound retries to prevent unbounded contention.
	for attempt := 0; attempt < 2; attempt++ {
		grant, err := s.authorizer.AuthorizeCommit(ctx, request.ActorID, request.TenantID, request.ResourceID)
		if err != nil {
			if errors.Is(err, ErrAuthorizationUnknown) {
				return CommitResult{}, ErrAuthorizationUnknown
			}
			if onlyErrorCause(err, ErrForbidden) {
				return CommitResult{}, ErrForbidden
			}
			return CommitResult{}, ErrAuthorizationUnknown
		}
		use := domain.AuthUseRequest{TenantID: request.TenantID, ActorID: request.ActorID, ResourceID: request.ResourceID, Operation: CommitIntentOperation}
		fence, err := AuthorizeFenceUse(grant.Fence, grant.Epoch, use, grant.Decision)
		if err != nil {
			return CommitResult{}, ErrAuthorizationUnknown
		}
		transaction.AuthorizationFence = fence
		result, err := s.store.CommitIntent(ctx, transaction)
		if err != nil {
			if errors.Is(err, ErrOutcomeUnknown) {
				return CommitResult{}, ErrOutcomeUnknown
			}
			if errors.Is(err, ErrInvalidRequest) {
				if onlyErrorCause(err, ErrInvalidRequest) {
					return CommitResult{}, ErrInvalidRequest
				}
				return CommitResult{}, ErrOutcomeUnknown
			}
			changed := errors.Is(err, ErrAuthorizationChanged)
			revisionConflict := errors.Is(err, ErrRevisionConflict)
			keyConflict := errors.Is(err, ErrIdempotencyConflict)
			if changed {
				if onlyErrorCause(err, ErrAuthorizationChanged) {
					continue
				}
				return CommitResult{}, ErrOutcomeUnknown
			}
			if revisionConflict {
				if onlyErrorCause(err, ErrRevisionConflict) {
					return CommitResult{}, err
				}
				return CommitResult{}, ErrOutcomeUnknown
			}
			if keyConflict {
				if onlyErrorCause(err, ErrIdempotencyConflict) {
					return CommitResult{}, err
				}
				return CommitResult{}, ErrOutcomeUnknown
			}
			return CommitResult{}, fmt.Errorf("%w: storage did not establish a committed result", ErrOutcomeUnknown)
		}
		if result.Revision == 0 || (request.Precondition == UpdateRevision && result.Revision <= request.ExpectedRevision) || strings.TrimSpace(result.WorkID) == "" {
			return CommitResult{}, fmt.Errorf("%w: invalid authority result", ErrOutcomeUnknown)
		}
		return result, nil
	}
	return CommitResult{}, ErrAuthorizationChanged
}

// A mixed error cannot establish a definitive rejection. Bound wrapper
// traversal and fail closed when a dependency reports multiple causes.
func onlyErrorCause(err, target error) bool {
	for depth := 0; err != nil && depth < 32; depth++ {
		if err == target {
			return true
		}
		if joined, ok := err.(interface{ Unwrap() []error }); ok {
			causes := joined.Unwrap()
			if len(causes) != 1 {
				return false
			}
			err = causes[0]
			continue
		}
		wrapped, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = wrapped.Unwrap()
	}
	return false
}

func commitDigest(request AtomicCommit) [sha256.Size]byte {
	h := sha256.New()
	for _, field := range []string{"switchyard.intent.commit.v1", request.TenantID, request.ResourceID, request.ActorID, string(request.Precondition)} {
		writeDigestField(h, []byte(field))
	}
	var revision [8]byte
	binary.BigEndian.PutUint64(revision[:], request.ExpectedRevision)
	writeDigestField(h, revision[:])
	writeDigestField(h, request.Content)
	var result [sha256.Size]byte
	copy(result[:], h.Sum(nil))
	return result
}

func writeDigestField(h hash.Hash, value []byte) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	_, _ = h.Write(length[:])
	_, _ = h.Write(value)
}

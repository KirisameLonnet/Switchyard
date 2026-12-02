package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"unicode/utf8"

	"switchyard/internal/domain"
)

var ErrIntentNotFound = errors.New("intent not found")

const IntentReadOperation = domain.AuthOperationIntentRead

// ActorID must come from an authenticated principal, not request data alone.
type CurrentIntentRequest struct {
	TenantID, ResourceID, ActorID string
	Revision                      uint64 // Zero selects the current published version.
}

type CurrentIntentRecord struct {
	TenantID, ResourceID string
	Revision             uint64
	Digest               string
	Content              []byte
}

type AtomicIntentRead struct {
	TenantID, ResourceID string
	AuthorizationFence   domain.AuthFencePreconditions
}

// IntentReadAuthorizer independently authorizes reading the exact resource.
// Its evidence must be trusted and current, not fabricated from request fields.
type IntentReadAuthorizer interface {
	AuthorizeIntentRead(context.Context, string, string, string) (CommitAuthorization, error)
}

// CurrentIntentStore reads the current version and its integrity evidence
// under a linearizable transaction (or equivalent guarantee) that also checks
// the active authorization fence and independently trusted epoch. A found
// result must include validated current/version/audit/work provenance. It must
// return absence only when authoritative scope-specific absence is proven;
// deletion, incomplete history, uncertain recovery or errors remain unknown.
// A conclusively changed fence returns ErrAuthorizationChanged. Returned
// Content must not be mutated concurrently by the store or any other party.
// This interface supplies no authentication, authority or recovery root.
type CurrentIntentStore interface {
	LookupCurrentIntent(context.Context, AtomicIntentRead) (CurrentIntentRecord, bool, error)
}

type publishedIntentStore interface {
	LookupIntentRevision(context.Context, AtomicIntentRead, uint64) (CurrentIntentRecord, bool, error)
}

type CurrentIntentService struct {
	store      CurrentIntentStore
	authorizer IntentReadAuthorizer
}

func NewCurrentIntentService(store CurrentIntentStore, authorizer IntentReadAuthorizer) (*CurrentIntentService, error) {
	if isNilCommitDependency(store) || isNilCommitDependency(authorizer) {
		return nil, ErrServiceNotConfigured
	}
	return &CurrentIntentService{store: store, authorizer: authorizer}, nil
}

// Get authorizes before any read and reauthorizes at most once if the fence
// has conclusively changed. Results are copied; no installed state is implied.
func (s *CurrentIntentService) Get(ctx context.Context, request CurrentIntentRequest) (CurrentIntentRecord, error) {
	if s == nil || isNilCommitDependency(s.store) || isNilCommitDependency(s.authorizer) {
		return CurrentIntentRecord{}, ErrServiceNotConfigured
	}
	if ctx == nil {
		return CurrentIntentRecord{}, ErrInvalidRequest
	}
	for _, id := range []string{request.TenantID, request.ResourceID, request.ActorID} {
		if len(id) > MaxCommitIDBytes || !utf8.ValidString(id) || strings.TrimSpace(id) == "" {
			return CurrentIntentRecord{}, ErrInvalidRequest
		}
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := ctx.Err(); err != nil {
			return CurrentIntentRecord{}, err
		}
		grant, err := s.authorizer.AuthorizeIntentRead(ctx, request.ActorID, request.TenantID, request.ResourceID)
		if canceled := ctx.Err(); canceled != nil {
			return CurrentIntentRecord{}, canceled
		}
		if err != nil {
			if grant != (CommitAuthorization{}) {
				return CurrentIntentRecord{}, ErrAuthorizationUnknown
			}
			if onlyErrorCause(err, ErrForbidden) {
				return CurrentIntentRecord{}, ErrForbidden
			}
			return CurrentIntentRecord{}, ErrAuthorizationUnknown
		}
		use := domain.AuthUseRequest{TenantID: request.TenantID, ActorID: request.ActorID, ResourceID: request.ResourceID, Operation: IntentReadOperation}
		fence, err := AuthorizeFenceUse(grant.Fence, grant.Epoch, use, grant.Decision)
		if err != nil {
			return CurrentIntentRecord{}, ErrAuthorizationUnknown
		}
		scope := AtomicIntentRead{TenantID: request.TenantID, ResourceID: request.ResourceID, AuthorizationFence: fence}
		var record CurrentIntentRecord
		var found bool
		if request.Revision == 0 {
			record, found, err = s.store.LookupCurrentIntent(ctx, scope)
		} else if history, ok := s.store.(publishedIntentStore); ok {
			record, found, err = history.LookupIntentRevision(ctx, scope, request.Revision)
		} else {
			return CurrentIntentRecord{}, ErrServiceNotConfigured
		}
		if canceled := ctx.Err(); canceled != nil {
			return CurrentIntentRecord{}, canceled
		}
		if err != nil {
			if found || !emptyIntentRecord(record) {
				return CurrentIntentRecord{}, ErrOutcomeUnknown
			}
			if onlyErrorCause(err, ErrAuthorizationChanged) {
				continue
			}
			return CurrentIntentRecord{}, ErrOutcomeUnknown
		}
		if !found {
			if !emptyIntentRecord(record) {
				return CurrentIntentRecord{}, ErrOutcomeUnknown
			}
			return CurrentIntentRecord{}, ErrIntentNotFound
		}
		if record.TenantID != request.TenantID || record.ResourceID != request.ResourceID || record.Revision == 0 ||
			request.Revision != 0 && request.Revision != record.Revision || len(record.Content) == 0 || len(record.Content) > MaxCommitIntentBytes {
			return CurrentIntentRecord{}, ErrOutcomeUnknown
		}
		content := append([]byte(nil), record.Content...)
		digest := sha256.Sum256(content)
		if record.Digest != hex.EncodeToString(digest[:]) {
			return CurrentIntentRecord{}, ErrOutcomeUnknown
		}
		if canceled := ctx.Err(); canceled != nil {
			return CurrentIntentRecord{}, canceled
		}
		record.Content = content
		return record, nil
	}
	return CurrentIntentRecord{}, ErrAuthorizationChanged
}

func emptyIntentRecord(r CurrentIntentRecord) bool {
	return r.TenantID == "" && r.ResourceID == "" && r.Revision == 0 && r.Digest == "" && r.Content == nil
}

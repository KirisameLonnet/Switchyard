package controller

import (
	"context"
	"errors"
	"strings"
	"unicode/utf8"

	"switchyard/internal/domain"
)

var ErrWorkNotFound = errors.New("work not found")

const WorkReadOperation = domain.AuthOperationWorkRead

// WorkQueryRequest's ActorID must be bound to the authenticated principal by
// the caller; request strings alone do not establish identity or authority.
type WorkQueryRequest struct{ TenantID, ResourceID, ActorID, WorkID string }
type WorkRecord struct {
	TenantID, ResourceID, WorkID string
	Revision                     uint64
	PlanHash, ArtifactDigest     string
	Installation                 *domain.RoutedWorkStatus
}
type AtomicWorkRead struct {
	TenantID, ResourceID, WorkID string
	AuthorizationFence           domain.AuthFencePreconditions
}

// WorkReadAuthorizer independently authorizes this actor's read operation on
// the exact tenant and resource. The returned evidence must be trusted and
// current; it cannot be fabricated from request fields or offline policy alone.
type WorkReadAuthorizer interface {
	AuthorizeWorkRead(context.Context, string, string, string) (CommitAuthorization, error)
}

// WorkReadStore must perform a linearizable scoped read and check the active
// authorization fence and independently trusted epoch in the same transaction
// or under an equivalent atomic guarantee. It must verify immutable work and
// associated version/audit provenance before returning a record; absence is
// definitive only for the authorized scope. Changed fence returns only
// ErrAuthorizationChanged. Unknown, malformed, incomplete or uncertain
// results must return an error, never a successful record or false absence.
// This interface itself supplies no authentication, storage or recovery root.
type WorkReadStore interface {
	LookupWork(context.Context, AtomicWorkRead) (WorkRecord, bool, error)
}

type WorkQueryService struct {
	store      WorkReadStore
	authorizer WorkReadAuthorizer
}

func NewWorkQueryService(store WorkReadStore, authorizer WorkReadAuthorizer) (*WorkQueryService, error) {
	if isNilCommitDependency(store) || isNilCommitDependency(authorizer) {
		return nil, ErrServiceNotConfigured
	}
	return &WorkQueryService{store: store, authorizer: authorizer}, nil
}

// Get authorizes each read before touching storage and reauthorizes at most
// once after a conclusively changed fence. It does not itself authenticate,
// establish storage integrity or provide a production authority.
func (s *WorkQueryService) Get(ctx context.Context, request WorkQueryRequest) (WorkRecord, error) {
	if s == nil || isNilCommitDependency(s.store) || isNilCommitDependency(s.authorizer) {
		return WorkRecord{}, ErrServiceNotConfigured
	}
	if ctx == nil {
		return WorkRecord{}, ErrInvalidRequest
	}
	for _, id := range []string{request.TenantID, request.ResourceID, request.ActorID, request.WorkID} {
		if len(id) > MaxCommitIDBytes || !utf8.ValidString(id) || strings.TrimSpace(id) == "" {
			return WorkRecord{}, ErrInvalidRequest
		}
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := ctx.Err(); err != nil {
			return WorkRecord{}, err
		}
		grant, err := s.authorizer.AuthorizeWorkRead(ctx, request.ActorID, request.TenantID, request.ResourceID)
		if canceled := ctx.Err(); canceled != nil {
			return WorkRecord{}, canceled
		}
		if err != nil {
			if grant != (CommitAuthorization{}) {
				return WorkRecord{}, ErrAuthorizationUnknown
			}
			if onlyErrorCause(err, ErrForbidden) {
				return WorkRecord{}, ErrForbidden
			}
			return WorkRecord{}, ErrAuthorizationUnknown
		}
		use := domain.AuthUseRequest{TenantID: request.TenantID, ActorID: request.ActorID, ResourceID: request.ResourceID, Operation: WorkReadOperation}
		fence, err := AuthorizeFenceUse(grant.Fence, grant.Epoch, use, grant.Decision)
		if err != nil {
			return WorkRecord{}, ErrAuthorizationUnknown
		}
		record, found, err := s.store.LookupWork(ctx, AtomicWorkRead{TenantID: request.TenantID, ResourceID: request.ResourceID, WorkID: request.WorkID, AuthorizationFence: fence})
		if canceled := ctx.Err(); canceled != nil {
			return WorkRecord{}, canceled
		}
		if err != nil {
			if found || record != (WorkRecord{}) {
				return WorkRecord{}, ErrOutcomeUnknown
			}
			if onlyErrorCause(err, ErrAuthorizationChanged) {
				continue
			}
			return WorkRecord{}, ErrOutcomeUnknown
		}
		if !found {
			if record != (WorkRecord{}) {
				return WorkRecord{}, ErrOutcomeUnknown
			}
			return WorkRecord{}, ErrWorkNotFound
		}
		if record.TenantID != request.TenantID || record.ResourceID != request.ResourceID || record.WorkID != request.WorkID || record.Revision == 0 ||
			(record.PlanHash != "" || record.ArtifactDigest != "") && (!validSHA256(record.PlanHash) || !validSHA256(record.ArtifactDigest)) {
			return WorkRecord{}, ErrOutcomeUnknown
		}
		return record, nil
	}
	return WorkRecord{}, ErrAuthorizationChanged
}

package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"unicode/utf8"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

var ErrWorkNotFound = errors.New("work not found")
var ErrWorkArtifactNotFound = errors.New("work has no published artifact")

const (
	WorkReadOperation         = domain.AuthOperationWorkRead
	WorkArtifactReadOperation = domain.AuthOperationArtifactRead
	MaxWorkArtifactBytes      = 4 << 20
)

// WorkQueryRequest's ActorID must be bound to the authenticated principal by
// the caller; request strings alone do not establish identity or authority.
type WorkQueryRequest struct{ TenantID, ResourceID, ActorID, WorkID string }
type WorkRecord struct {
	TenantID, ResourceID, WorkID string
	Revision                     uint64
	PlanHash, ArtifactDigest     string
	Installation                 *domain.RoutedWorkStatus
	RoleBindingInstallation      *domain.RoleBindingWorkStatus
	Artifact                     *WorkArtifact
	Traffic                      *compiler.PublishedTraffic
}
type WorkArtifact struct{ Content []byte }

type AtomicWorkRead struct {
	TenantID, ResourceID, WorkID string
	AuthorizationFence           domain.AuthFencePreconditions
	ReadArtifact                 bool
	Traffic                      *compiler.PublishedTrafficQuery
}

// WorkReadAuthorizer independently authorizes this actor's read operation on
// the exact tenant and resource. The returned evidence must be trusted and
// current; it cannot be fabricated from request fields or offline policy alone.
type WorkReadAuthorizer interface {
	AuthorizeWorkRead(context.Context, string, string, string) (CommitAuthorization, error)
}

type WorkArtifactReadAuthorizer interface {
	AuthorizeWorkArtifactRead(context.Context, string, string, string) (CommitAuthorization, error)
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
	return s.get(ctx, request, nil)
}

// GetTraffic has the same resource scope as Get. The store projects only
// the requested node's published decision and never returns artifact bytes.
func (s *WorkQueryService) GetTraffic(ctx context.Context, request WorkQueryRequest, traffic compiler.PublishedTrafficQuery) (WorkRecord, error) {
	return s.get(ctx, request, &traffic)
}

func (s *WorkQueryService) get(ctx context.Context, request WorkQueryRequest, traffic *compiler.PublishedTrafficQuery) (WorkRecord, error) {
	if s == nil || isNilCommitDependency(s.store) || isNilCommitDependency(s.authorizer) {
		return WorkRecord{}, ErrServiceNotConfigured
	}
	return s.read(ctx, request, WorkReadOperation, s.authorizer.AuthorizeWorkRead, traffic)
}

func (s *WorkQueryService) GetArtifact(ctx context.Context, request WorkQueryRequest) (WorkRecord, error) {
	if s == nil || isNilCommitDependency(s.store) {
		return WorkRecord{}, ErrServiceNotConfigured
	}
	authorizer, ok := s.authorizer.(WorkArtifactReadAuthorizer)
	if !ok || isNilCommitDependency(authorizer) {
		return WorkRecord{}, ErrServiceNotConfigured
	}
	return s.read(ctx, request, WorkArtifactReadOperation, authorizer.AuthorizeWorkArtifactRead, nil)
}

func (s *WorkQueryService) read(ctx context.Context, request WorkQueryRequest, operation string,
	authorize func(context.Context, string, string, string) (CommitAuthorization, error),
	traffic *compiler.PublishedTrafficQuery,
) (WorkRecord, error) {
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
		use := domain.AuthUseRequest{TenantID: request.TenantID, ActorID: request.ActorID, ResourceID: request.ResourceID, Operation: operation}
		fence, err := authorizeWorkScope(ctx, use, authorize)
		if err != nil {
			return WorkRecord{}, err
		}
		readArtifact := operation == WorkArtifactReadOperation
		record, found, err := s.store.LookupWork(ctx, AtomicWorkRead{TenantID: request.TenantID, ResourceID: request.ResourceID,
			WorkID: request.WorkID, AuthorizationFence: fence, ReadArtifact: readArtifact, Traffic: traffic})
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
		if record.RoleBindingInstallation != nil && (record.Installation != nil || !domain.IsRoleBindingResourceID(record.ResourceID)) {
			return WorkRecord{}, ErrOutcomeUnknown
		}
		if (traffic == nil) != (record.Traffic == nil) {
			return WorkRecord{}, ErrOutcomeUnknown
		}
		if readArtifact {
			if record.Installation != nil || record.RoleBindingInstallation != nil {
				return WorkRecord{}, ErrOutcomeUnknown
			}
			if record.PlanHash == "" && record.Artifact == nil {
				return WorkRecord{}, ErrWorkArtifactNotFound
			}
			if record.Artifact == nil || len(record.Artifact.Content) == 0 || len(record.Artifact.Content) > MaxWorkArtifactBytes {
				return WorkRecord{}, ErrOutcomeUnknown
			}
			digest := sha256.Sum256(record.Artifact.Content)
			if hex.EncodeToString(digest[:]) != record.ArtifactDigest {
				return WorkRecord{}, ErrOutcomeUnknown
			}
		} else if record.Artifact != nil {
			return WorkRecord{}, ErrOutcomeUnknown
		}
		return record, nil
	}
	return WorkRecord{}, ErrAuthorizationChanged
}

func authorizeWorkScope(ctx context.Context, use domain.AuthUseRequest,
	authorize func(context.Context, string, string, string) (CommitAuthorization, error),
) (domain.AuthFencePreconditions, error) {
	grant, err := authorize(ctx, use.ActorID, use.TenantID, use.ResourceID)
	if canceled := ctx.Err(); canceled != nil {
		return domain.AuthFencePreconditions{}, canceled
	}
	if err != nil {
		if grant == (CommitAuthorization{}) && onlyErrorCause(err, ErrForbidden) {
			return domain.AuthFencePreconditions{}, ErrForbidden
		}
		return domain.AuthFencePreconditions{}, ErrAuthorizationUnknown
	}
	fence, err := AuthorizeFenceUse(grant.Fence, grant.Epoch, use, grant.Decision)
	if err != nil {
		return domain.AuthFencePreconditions{}, ErrAuthorizationUnknown
	}
	return fence, nil
}

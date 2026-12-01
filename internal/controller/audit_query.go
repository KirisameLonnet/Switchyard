package controller

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math"

	"switchyard/internal/domain"
)

const MaxAuditPageSize = 4

var ErrAuditNotFound = errors.New("audit event not found")

type AuditScope struct{ TenantID, ResourceID, ActorID string }

type AtomicAuditScope struct {
	TenantID, ResourceID string
	Fence                domain.AuthFencePreconditions
}

type AtomicAuditList struct {
	Scope    AtomicAuditScope
	PageSize uint32
	Before   int64
}

type AtomicAuditGet struct {
	Scope   AtomicAuditScope
	EventID string
}

type AuditPage struct {
	Events     []domain.AuditEvent
	NextBefore int64
}

type AuditAuthorizer interface {
	AuthorizeAudit(context.Context, domain.AuthUseRequest) (CommitAuthorization, error)
}

type AuditStore interface {
	ListAudit(context.Context, AtomicAuditList) (AuditPage, error)
	GetAudit(context.Context, AtomicAuditGet) (domain.AuditEvent, error)
}

type AuditProjection interface {
	ProjectAudit(context.Context, []domain.AuditEvent) error
}

type AuditQueryService struct {
	store      AuditStore
	authorizer AuditAuthorizer
}

func NewAuditQueryService(store AuditStore, authorizer AuditAuthorizer) (*AuditQueryService, error) {
	if isNilCommitDependency(store) || isNilCommitDependency(authorizer) {
		return nil, ErrServiceNotConfigured
	}
	return &AuditQueryService{store: store, authorizer: authorizer}, nil
}

func (s *AuditQueryService) List(ctx context.Context, scope AuditScope, pageSize uint32, token string) ([]domain.AuditEvent, string, error) {
	if pageSize > MaxAuditPageSize || len(token) > base64.RawURLEncoding.EncodedLen(8+sha256.Size) {
		return nil, "", ErrInvalidRequest
	}
	if pageSize == 0 {
		pageSize = MaxAuditPageSize
	}
	for range 2 {
		authorized, err := s.authorize(ctx, scope, domain.AuthOperationAuditList)
		if err != nil {
			return nil, "", err
		}
		before, err := auditCursor(authorized, token)
		if err != nil {
			return nil, "", err
		}
		page, err := s.store.ListAudit(ctx, AtomicAuditList{Scope: authorized, PageSize: pageSize, Before: before})
		if canceled := ctx.Err(); canceled != nil {
			return nil, "", canceled
		}
		if err != nil {
			if page.NextBefore == 0 && len(page.Events) == 0 && onlyErrorCause(err, ErrAuthorizationChanged) {
				continue
			}
			return nil, "", ErrOutcomeUnknown
		}
		if len(page.Events) > int(pageSize) || page.NextBefore != 0 &&
			(len(page.Events) != int(pageSize) || page.NextBefore < 2 || before != 0 && page.NextBefore >= before) {
			return nil, "", ErrOutcomeUnknown
		}
		seen := make(map[string]bool, len(page.Events))
		for _, event := range page.Events {
			if !validAuditScopeEvent(scope, event) || seen[event.ID] {
				return nil, "", ErrOutcomeUnknown
			}
			seen[event.ID] = true
		}
		return page.Events, encodeAuditCursor(authorized, page.NextBefore), nil
	}
	return nil, "", ErrAuthorizationChanged
}

func (s *AuditQueryService) Get(ctx context.Context, scope AuditScope, id string) (domain.AuditEvent, error) {
	if !domain.AuditEventIDValid(id) {
		return domain.AuditEvent{}, ErrInvalidRequest
	}
	for range 2 {
		authorized, err := s.authorize(ctx, scope, domain.AuthOperationAuditGet)
		if err != nil {
			return domain.AuditEvent{}, err
		}
		event, err := s.store.GetAudit(ctx, AtomicAuditGet{Scope: authorized, EventID: id})
		if canceled := ctx.Err(); canceled != nil {
			return domain.AuditEvent{}, canceled
		}
		switch {
		case event == (domain.AuditEvent{}) && onlyErrorCause(err, ErrAuthorizationChanged):
			continue
		case event == (domain.AuditEvent{}) && onlyErrorCause(err, ErrAuditNotFound):
			return domain.AuditEvent{}, ErrAuditNotFound
		case err != nil || event.ID != id || !validAuditScopeEvent(scope, event):
			return domain.AuditEvent{}, ErrOutcomeUnknown
		}
		return event, nil
	}
	return domain.AuditEvent{}, ErrAuthorizationChanged
}

func (s *AuditQueryService) authorize(ctx context.Context, scope AuditScope, operation string) (AtomicAuditScope, error) {
	if s == nil || ctx == nil {
		return AtomicAuditScope{}, ErrServiceNotConfigured
	}
	use := domain.AuthUseRequest{TenantID: scope.TenantID, ResourceID: scope.ResourceID, ActorID: scope.ActorID, Operation: operation}
	fence, err := authorizeWorkScope(ctx, use, func(ctx context.Context, _, _, _ string) (CommitAuthorization, error) {
		return s.authorizer.AuthorizeAudit(ctx, use)
	})
	if err != nil {
		return AtomicAuditScope{}, err
	}
	return AtomicAuditScope{TenantID: scope.TenantID, ResourceID: scope.ResourceID, Fence: fence}, nil
}

func validAuditScopeEvent(scope AuditScope, event domain.AuditEvent) bool {
	return event.TenantID == scope.TenantID && event.ResourceID == scope.ResourceID && event.Valid()
}

func auditCursor(scope AtomicAuditScope, token string) (int64, error) {
	if token == "" {
		return 0, nil
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(raw) != 8+sha256.Size {
		return 0, ErrInvalidRequest
	}
	value := binary.BigEndian.Uint64(raw)
	identity := auditCursorDigest(scope)
	if value < 2 || value > math.MaxInt64 || subtle.ConstantTimeCompare(raw[8:], identity) != 1 {
		return 0, ErrInvalidRequest
	}
	return int64(value), nil
}

func encodeAuditCursor(scope AtomicAuditScope, before int64) string {
	if before == 0 {
		return ""
	}
	raw := binary.BigEndian.AppendUint64(nil, uint64(before))
	return base64.RawURLEncoding.EncodeToString(append(raw, auditCursorDigest(scope)...))
}

func auditCursorDigest(scope AtomicAuditScope) []byte {
	hash := sha256.New()
	for _, part := range []string{"switchyard.audit-page.v1", scope.TenantID, scope.ResourceID, scope.Fence.AuthorityEpoch} {
		writeDigestField(hash, []byte(part))
	}
	return hash.Sum(nil)
}

package controller

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"slices"

	"switchyard/internal/domain"
)

var ErrAuditCursorChanged = errors.New("audit query or authorization changed")

const MaxAuditSearchResources = 256

type AtomicAuditSearch struct {
	TenantID  string
	Resources []string
	Fence     domain.AuthFencePreconditions
	Filters   domain.AuditFilters
	PageSize  uint32
	Before    int64
}

type auditSearchStore interface {
	SearchAudit(context.Context, AtomicAuditSearch) (AuditPage, error)
}

type auditSearchAuthorizer interface {
	AuthorizeAuditResources(ctx context.Context, actor, tenant string) ([]string, domain.AuthFencePreconditions, error)
}

func (s *AuditQueryService) Search(ctx context.Context, scope AuditScope, filters domain.AuditFilters, size uint32, token string) ([]domain.AuditEvent, string, error) {
	if !filters.Valid() || size > MaxAuditPageSize || len(token) > base64.RawURLEncoding.EncodedLen(8+sha256.Size) {
		return nil, "", ErrInvalidRequest
	}
	if s == nil || ctx == nil {
		return nil, "", ErrServiceNotConfigured
	}
	store, ok := s.store.(auditSearchStore)
	if !ok {
		return nil, "", ErrServiceNotConfigured
	}
	if size == 0 {
		size = MaxAuditPageSize
	}
	for range 2 {
		resources, fence, err := s.authorizeSearch(ctx, scope)
		if err != nil {
			return nil, "", err
		}
		request := AtomicAuditSearch{TenantID: scope.TenantID, Resources: resources, Fence: fence, Filters: filters, PageSize: size}
		digest := auditSearchDigest(request, scope.ActorID)
		request.Before, err = readAuditSearchCursor(token, digest)
		if err != nil {
			return nil, "", err
		}
		page, err := store.SearchAudit(ctx, request)
		if canceled := ctx.Err(); canceled != nil {
			return nil, "", canceled
		}
		if err != nil {
			if page.NextBefore == 0 && len(page.Events) == 0 && onlyErrorCause(err, ErrAuthorizationChanged) {
				continue
			}
			return nil, "", ErrOutcomeUnknown
		}
		if len(page.Events) > int(size) || page.NextBefore != 0 && (page.NextBefore < 2 || request.Before != 0 && page.NextBefore >= request.Before) {
			return nil, "", ErrOutcomeUnknown
		}
		seen := make(map[string]bool, len(page.Events))
		for _, event := range page.Events {
			if event.TenantID != request.TenantID || !event.Valid() || !slices.Contains(resources, event.ResourceID) || !filters.Matches(event) || seen[event.ID] {
				return nil, "", ErrOutcomeUnknown
			}
			seen[event.ID] = true
		}
		return page.Events, encodeAuditSearchCursor(page.NextBefore, digest), nil
	}
	return nil, "", ErrAuthorizationChanged
}

func (s *AuditQueryService) authorizeSearch(ctx context.Context, scope AuditScope) ([]string, domain.AuthFencePreconditions, error) {
	if scope.ResourceID != "" {
		authorized, err := s.authorize(ctx, scope, domain.AuthOperationAuditList)
		return []string{scope.ResourceID}, authorized.Fence, err
	}
	auth, ok := s.authorizer.(auditSearchAuthorizer)
	if !ok {
		return nil, domain.AuthFencePreconditions{}, ErrServiceNotConfigured
	}
	resources, fence, err := auth.AuthorizeAuditResources(ctx, scope.ActorID, scope.TenantID)
	if err != nil {
		return nil, domain.AuthFencePreconditions{}, err
	}
	if len(resources) == 0 || len(resources) > MaxAuditSearchResources || fence.TenantID != scope.TenantID || fence.FenceRevision == 0 || fence.EpochRevision == 0 {
		return nil, domain.AuthFencePreconditions{}, ErrAuthorizationUnknown
	}
	return resources, fence, nil
}

func auditSearchDigest(request AtomicAuditSearch, actor string) [sha256.Size]byte {
	shape := struct {
		Actor   string
		Request AtomicAuditSearch
	}{actor, request}
	raw, _ := json.Marshal(shape)
	return sha256.Sum256(append([]byte("switchyard.audit-search.v1\x00"), raw...))
}

func readAuditSearchCursor(token string, digest [sha256.Size]byte) (int64, error) {
	if token == "" {
		return 0, nil
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(raw) != 8+sha256.Size {
		return 0, ErrInvalidRequest
	}
	value := binary.BigEndian.Uint64(raw)
	if value < 2 || value > math.MaxInt64 {
		return 0, ErrInvalidRequest
	}
	if subtle.ConstantTimeCompare(raw[8:], digest[:]) != 1 {
		return 0, ErrAuditCursorChanged
	}
	return int64(value), nil
}

func encodeAuditSearchCursor(before int64, digest [sha256.Size]byte) string {
	if before == 0 {
		return ""
	}
	raw := binary.BigEndian.AppendUint64(nil, uint64(before))
	return base64.RawURLEncoding.EncodeToString(append(raw, digest[:]...))
}

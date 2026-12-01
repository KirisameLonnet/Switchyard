package controller

import (
	"context"
	"strings"
	"unicode/utf8"

	"switchyard/internal/domain"
)

const (
	WorkListOperation = domain.AuthOperationWorkList
	MaxWorkPageSize   = 4
)

type ListWorkRequest struct {
	TenantID, ResourceID, ActorID string
	BeforeRevision                uint64
	PageSize                      uint32
}

type AtomicWorkList struct {
	TenantID, ResourceID string
	BeforeRevision       uint64
	PageSize             uint32
	AuthorizationFence   domain.AuthFencePreconditions
}

type WorkPage struct {
	LatestRevision     uint64
	NextBeforeRevision uint64
	Items              []WorkRecord
}

type WorkListAuthorizer interface {
	AuthorizeWorkList(context.Context, string, string, string) (CommitAuthorization, error)
}

type WorkListStore interface {
	ListWork(context.Context, AtomicWorkList) (WorkPage, error)
}

func (s *WorkQueryService) List(ctx context.Context, request ListWorkRequest) (WorkPage, error) {
	if ctx == nil || request.PageSize > MaxWorkPageSize {
		return WorkPage{}, ErrInvalidRequest
	}
	for _, id := range []string{request.TenantID, request.ResourceID, request.ActorID} {
		if len(id) > MaxCommitIDBytes || !utf8.ValidString(id) || strings.TrimSpace(id) == "" {
			return WorkPage{}, ErrInvalidRequest
		}
	}
	if s == nil {
		return WorkPage{}, ErrServiceNotConfigured
	}
	store, ok := s.store.(WorkListStore)
	authorizer, authorized := s.authorizer.(WorkListAuthorizer)
	if !ok || !authorized || isNilCommitDependency(store) || isNilCommitDependency(authorizer) {
		return WorkPage{}, ErrServiceNotConfigured
	}
	if request.PageSize == 0 {
		request.PageSize = MaxWorkPageSize
	}
	use := domain.AuthUseRequest{TenantID: request.TenantID, ActorID: request.ActorID, ResourceID: request.ResourceID, Operation: WorkListOperation}
	for range 2 {
		if err := ctx.Err(); err != nil {
			return WorkPage{}, err
		}
		fence, err := authorizeWorkScope(ctx, use, authorizer.AuthorizeWorkList)
		if err != nil {
			return WorkPage{}, err
		}
		page, err := store.ListWork(ctx, AtomicWorkList{TenantID: request.TenantID, ResourceID: request.ResourceID,
			BeforeRevision: request.BeforeRevision, PageSize: request.PageSize, AuthorizationFence: fence})
		if canceled := ctx.Err(); canceled != nil {
			return WorkPage{}, canceled
		}
		if err != nil {
			if page.LatestRevision == 0 && page.NextBeforeRevision == 0 && len(page.Items) == 0 {
				if onlyErrorCause(err, ErrAuthorizationChanged) {
					continue
				}
				if onlyErrorCause(err, ErrInvalidRequest) {
					return WorkPage{}, ErrInvalidRequest
				}
			}
			return WorkPage{}, ErrOutcomeUnknown
		}
		if !validWorkPage(page, request) {
			return WorkPage{}, ErrOutcomeUnknown
		}
		return page, nil
	}
	return WorkPage{}, ErrAuthorizationChanged
}

func validWorkPage(page WorkPage, request ListWorkRequest) bool {
	if page.LatestRevision == 0 {
		return request.BeforeRevision == 0 && len(page.Items) == 0 && page.NextBeforeRevision == 0
	}
	top := page.LatestRevision
	if request.BeforeRevision != 0 {
		top = request.BeforeRevision - 1
	}
	if top > page.LatestRevision || uint64(len(page.Items)) != min(top, uint64(request.PageSize)) {
		return false
	}
	seen := make(map[string]bool, len(page.Items))
	for _, row := range page.Items {
		if row.TenantID != request.TenantID || row.ResourceID != request.ResourceID || row.WorkID == "" || seen[row.WorkID] ||
			row.Revision != top || row.Artifact != nil || row.Installation != nil ||
			(row.PlanHash != "" || row.ArtifactDigest != "") && (!validSHA256(row.PlanHash) || !validSHA256(row.ArtifactDigest)) {
			return false
		}
		seen[row.WorkID] = true
		top--
	}
	if top > 0 {
		return page.NextBeforeRevision == top+1
	}
	return page.NextBeforeRevision == 0
}

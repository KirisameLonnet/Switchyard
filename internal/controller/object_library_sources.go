package controller

import (
	"context"
	"encoding/json"
	"strings"
	"unicode/utf8"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

type objectLibrarySourcesStore interface {
	LookupObjectLibrarySources(context.Context, AtomicIntentRead) (domain.ObjectLibrarySourcesRegistration, error)
}

// GetObjectLibrarySources also supplies the library ID for authorized resource
// discovery. It reads only the exact resource granted to the authenticated actor.
func (s *CommitService) GetObjectLibrarySources(ctx context.Context, request CurrentIntentRequest) (domain.ObjectLibrarySourcesRegistration, error) {
	var empty domain.ObjectLibrarySourcesRegistration
	if s == nil || isNilCommitDependency(s.store) || isNilCommitDependency(s.authorizer) {
		return empty, ErrServiceNotConfigured
	}
	if ctx == nil || !domain.IsObjectLibraryResourceID(request.ResourceID) {
		return empty, ErrInvalidRequest
	}
	for _, id := range []string{request.TenantID, request.ActorID} {
		if len(id) > MaxCommitIDBytes || !utf8.ValidString(id) || strings.TrimSpace(id) == "" {
			return empty, ErrInvalidRequest
		}
	}
	store, ok := s.store.(objectLibrarySourcesStore)
	if !ok {
		return empty, ErrServiceNotConfigured
	}
	auth, ok := s.authorizer.(IntentReadAuthorizer)
	if !ok {
		return empty, ErrServiceNotConfigured
	}
	for range 2 {
		if err := ctx.Err(); err != nil {
			return empty, err
		}
		grant, err := auth.AuthorizeIntentRead(ctx, request.ActorID, request.TenantID, request.ResourceID)
		if err != nil {
			if grant == (CommitAuthorization{}) && onlyErrorCause(err, ErrForbidden) {
				return empty, ErrForbidden
			}
			return empty, ErrAuthorizationUnknown
		}
		fence, err := AuthorizeFenceUse(grant.Fence, grant.Epoch, domain.AuthUseRequest{TenantID: request.TenantID, ActorID: request.ActorID, ResourceID: request.ResourceID, Operation: IntentReadOperation}, grant.Decision)
		if err != nil {
			return empty, ErrAuthorizationUnknown
		}
		registration, err := store.LookupObjectLibrarySources(ctx, AtomicIntentRead{TenantID: request.TenantID, ResourceID: request.ResourceID, AuthorizationFence: fence})
		if canceled := ctx.Err(); canceled != nil {
			return empty, canceled
		}
		if err != nil {
			if onlyErrorCause(err, ErrAuthorizationChanged) {
				continue
			}
			return empty, err
		}
		raw, err := json.Marshal(registration)
		if err != nil {
			return empty, ErrOutcomeUnknown
		}
		result, err := compiler.ParseObjectLibrarySources(raw)
		if err != nil || result.TenantID != request.TenantID || domain.ObjectLibraryResourceID(result.TenantID, result.LibraryID) != request.ResourceID {
			return empty, ErrOutcomeUnknown
		}
		return result, nil
	}
	return empty, ErrAuthorizationChanged
}

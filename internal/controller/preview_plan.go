package controller

import (
	"context"

	"switchyard/internal/domain"
)

type compilationPreviewStore interface {
	PreviewCompilation(context.Context, AtomicCommit) (string, error)
}

func (s *CommitService) PreviewPlan(ctx context.Context, request PreviewIntentRequest) (string, error) {
	if domain.IsObjectLibraryResourceID(request.ResourceID) || domain.IsRoleBindingResourceID(request.ResourceID) || domain.IsEgressTargetResourceID(request.ResourceID) {
		return "", ErrInvalidRequest
	}
	store, ok := s.store.(compilationPreviewStore)
	if !ok {
		return "", ErrServiceNotConfigured
	}
	for attempt := 0; attempt < 2; attempt++ {
		grant, err := s.authorizer.AuthorizeCommit(ctx, request.ActorID, request.TenantID, request.ResourceID)
		if onlyErrorCause(err, ErrForbidden) && grant == (CommitAuthorization{}) {
			return "", ErrForbidden
		}
		if err != nil {
			return "", ErrAuthorizationUnknown
		}
		use := domain.AuthUseRequest{TenantID: request.TenantID, ActorID: request.ActorID, ResourceID: request.ResourceID, Operation: CommitIntentOperation}
		fence, err := AuthorizeFenceUse(grant.Fence, grant.Epoch, use, grant.Decision)
		if err != nil {
			return "", ErrAuthorizationUnknown
		}
		result, err := store.PreviewCompilation(ctx, AtomicCommit{TenantID: request.TenantID, ResourceID: request.ResourceID,
			ActorID: request.ActorID, ExpectedRevision: request.ExpectedRevision, ExpectedInputGeneration: request.ExpectedInputGeneration,
			Content: request.Candidate, AuthorizationFence: fence})
		if canceled := ctx.Err(); canceled != nil {
			return "", canceled
		}
		if onlyErrorCause(err, ErrAuthorizationChanged) && result == "" {
			continue
		}
		if err != nil && result != "" || result != "" && !validSHA256(result) {
			return "", ErrOutcomeUnknown
		}
		return result, err
	}
	return "", ErrAuthorizationChanged
}

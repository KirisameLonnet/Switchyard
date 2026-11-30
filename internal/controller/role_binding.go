package controller

import (
	"bytes"
	"context"
	"reflect"
	"strings"
	"unicode/utf8"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

type RoleBindingPreview struct {
	Compilation []byte
	PlanHash    string
	Change      domain.RoleBindingChange
}

type roleBindingPreviewStore interface {
	PreviewRoleBindingCompilation(context.Context, AtomicCommit) (RoleBindingPreview, error)
}

func (s *CommitService) authorizeBindingRead(ctx context.Context, actor, tenant, resource string, expected domain.AuthFencePreconditions) (domain.AuthFencePreconditions, error) {
	var empty domain.AuthFencePreconditions
	authorizer, ok := s.authorizer.(IntentReadAuthorizer)
	if !ok {
		return empty, ErrServiceNotConfigured
	}
	grant, err := authorizer.AuthorizeIntentRead(ctx, actor, tenant, resource)
	if canceled := ctx.Err(); canceled != nil {
		return empty, canceled
	}
	if err != nil {
		if grant == (CommitAuthorization{}) && onlyErrorCause(err, ErrForbidden) {
			return empty, ErrForbidden
		}
		return empty, ErrAuthorizationUnknown
	}
	fence, err := AuthorizeFenceUse(grant.Fence, grant.Epoch, domain.AuthUseRequest{TenantID: tenant, ActorID: actor, ResourceID: resource, Operation: IntentReadOperation}, grant.Decision)
	if err != nil {
		return empty, ErrAuthorizationUnknown
	}
	if fence != expected {
		return empty, ErrAuthorizationChanged
	}
	return fence, nil
}

func (s *CommitService) PreviewRoleBinding(ctx context.Context, request PreviewIntentRequest) (RoleBindingPreview, error) {
	var empty RoleBindingPreview
	if s == nil || isNilCommitDependency(s.store) || isNilCommitDependency(s.authorizer) {
		return empty, ErrServiceNotConfigured
	}
	if ctx == nil || (request.ExpectedRevision == 0) != request.CreateIfAbsent || len(request.Candidate) == 0 || len(request.Candidate) > MaxCommitIntentBytes || !domain.IsRoleBindingResourceID(request.ResourceID) {
		return empty, ErrInvalidRequest
	}
	for _, id := range []string{request.TenantID, request.ActorID, request.ResourceID} {
		if len(id) > MaxCommitIDBytes || !utf8.ValidString(id) || strings.TrimSpace(id) == "" {
			return empty, ErrInvalidRequest
		}
	}
	content := append([]byte(nil), request.Candidate...)
	binding, err := compiler.ParseRoleBindingIntent(request.TenantID, content)
	if err != nil || domain.RoleBindingResourceID(binding.Subject) != request.ResourceID {
		return empty, ErrInvalidRequest
	}
	store, ok := s.store.(roleBindingPreviewStore)
	if !ok {
		return empty, ErrServiceNotConfigured
	}
	for range 2 {
		if err := ctx.Err(); err != nil {
			return empty, err
		}
		grant, err := s.authorizer.AuthorizeCommit(ctx, request.ActorID, request.TenantID, request.ResourceID)
		if err != nil {
			if grant == (CommitAuthorization{}) && onlyErrorCause(err, ErrForbidden) {
				return empty, ErrForbidden
			}
			return empty, ErrAuthorizationUnknown
		}
		fence, err := AuthorizeFenceUse(grant.Fence, grant.Epoch, domain.AuthUseRequest{TenantID: request.TenantID, ActorID: request.ActorID, ResourceID: request.ResourceID, Operation: CommitIntentOperation}, grant.Decision)
		if err != nil {
			return empty, ErrAuthorizationUnknown
		}
		atomic := AtomicCommit{TenantID: request.TenantID, ResourceID: request.ResourceID, ActorID: request.ActorID, ExpectedRevision: request.ExpectedRevision, Content: append([]byte(nil), content...), AuthorizationFence: fence}
		if request.ExpectedRevision != 0 {
			atomic.RoleReadFence, err = s.authorizeBindingRead(ctx, request.ActorID, request.TenantID, request.ResourceID, fence)
			if onlyErrorCause(err, ErrAuthorizationChanged) {
				continue
			}
			if err != nil {
				return empty, err
			}
		}
		if binding.Managed {
			atomic.PolicyReadFence, err = s.authorizeBindingRead(ctx, request.ActorID, request.TenantID, binding.Policy.ResourceID, fence)
			if onlyErrorCause(err, ErrAuthorizationChanged) {
				continue
			}
			if err != nil {
				return empty, err
			}
		}
		preview, err := store.PreviewRoleBindingCompilation(ctx, atomic)
		if canceled := ctx.Err(); canceled != nil {
			return empty, canceled
		}
		if err != nil {
			if len(preview.Compilation) != 0 || preview.PlanHash != "" {
				return empty, ErrOutcomeUnknown
			}
			if onlyErrorCause(err, ErrAuthorizationChanged) {
				continue
			}
			return empty, err
		}
		compiled, err := compiler.VerifyRoleBindingRelease(preview.Compilation, request.TenantID, request.ResourceID, preview.PlanHash)
		if err != nil || compiled.IR.Revision != request.ExpectedRevision+1 || !bytes.Equal(compiled.IR.BindingJSON, content) {
			return empty, ErrOutcomeUnknown
		}
		change, err := domain.AssessRoleBindingChange(compiled.IR.Baseline, request.ExpectedRevision, compiled.IR.Binding)
		if err != nil {
			return empty, ErrOutcomeUnknown
		}
		change.ExistingConnections = compiled.IR.ConnectionEffect
		if !reflect.DeepEqual(change, preview.Change) {
			return empty, ErrOutcomeUnknown
		}
		preview.Compilation = append([]byte(nil), preview.Compilation...)
		return preview, nil
	}
	return empty, ErrAuthorizationChanged
}

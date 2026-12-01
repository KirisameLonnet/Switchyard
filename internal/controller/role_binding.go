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

type RoleBindingReadRequest struct {
	Subject domain.RoleBindingSubject
	ActorID string
}

type RoleBindingRecord struct {
	ResourceID           string
	WorkID               string
	Revision             uint64
	Digest               string
	Binding              domain.RoleBindingIntent
	RegisteredManagement *domain.RoleBindingManagement
	InputGeneration      uint64
	OptionsState         string
}

type roleBindingReadStore interface {
	LookupRoleBinding(context.Context, AtomicIntentRead, domain.RoleBindingSubject) (RoleBindingRecord, error)
}

// GetRoleBinding reads committed intent or proven absence for a registered
// role. It never derives binding state from current observation or UI caches.
func (s *CommitService) GetRoleBinding(ctx context.Context, request RoleBindingReadRequest) (RoleBindingRecord, error) {
	var empty RoleBindingRecord
	if s == nil || isNilCommitDependency(s.store) || isNilCommitDependency(s.authorizer) {
		return empty, ErrServiceNotConfigured
	}
	if ctx == nil || !request.Subject.Valid() || len(request.ActorID) > MaxCommitIDBytes || !utf8.ValidString(request.ActorID) || strings.TrimSpace(request.ActorID) == "" {
		return empty, ErrInvalidRequest
	}
	store, ok := s.store.(roleBindingReadStore)
	if !ok {
		return empty, ErrServiceNotConfigured
	}
	read, ok := s.authorizer.(IntentReadAuthorizer)
	if !ok {
		return empty, ErrServiceNotConfigured
	}
	resource := domain.RoleBindingResourceID(request.Subject)
	for range 2 {
		if err := ctx.Err(); err != nil {
			return empty, err
		}
		grant, err := read.AuthorizeIntentRead(ctx, request.ActorID, request.Subject.TenantID, resource)
		if err != nil {
			if grant == (CommitAuthorization{}) && onlyErrorCause(err, ErrForbidden) {
				return empty, ErrForbidden
			}
			return empty, ErrAuthorizationUnknown
		}
		fence, err := AuthorizeFenceUse(grant.Fence, grant.Epoch, domain.AuthUseRequest{TenantID: request.Subject.TenantID, ActorID: request.ActorID, ResourceID: resource, Operation: IntentReadOperation}, grant.Decision)
		if err != nil {
			return empty, ErrAuthorizationUnknown
		}
		record, err := store.LookupRoleBinding(ctx, AtomicIntentRead{TenantID: request.Subject.TenantID, ResourceID: resource, AuthorizationFence: fence}, request.Subject)
		if canceled := ctx.Err(); canceled != nil {
			return empty, canceled
		}
		if err != nil {
			if !reflect.DeepEqual(record, empty) {
				return empty, ErrOutcomeUnknown
			}
			if onlyErrorCause(err, ErrAuthorizationChanged) {
				continue
			}
			return empty, err
		}
		binding, err := record.Binding.Canonical()
		if err != nil || record.ResourceID != resource || binding.Subject != request.Subject || record.Revision == 0 && (record.Digest != "" || binding.Managed) || record.Revision != 0 && !validSHA256(record.Digest) {
			return empty, ErrOutcomeUnknown
		}
		record.Binding = binding
		return record, nil
	}
	return empty, ErrAuthorizationChanged
}

type roleBindingPreviewStore interface {
	PreviewRoleBindingCompilation(context.Context, AtomicCommit) (RoleBindingPreview, error)
}

func (s *CommitService) authorizeIntentReadWithFence(ctx context.Context, actor, tenant, resource string, expected domain.AuthFencePreconditions) (domain.AuthFencePreconditions, error) {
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
			atomic.BaselineReadFence, err = s.authorizeIntentReadWithFence(ctx, request.ActorID, request.TenantID, request.ResourceID, fence)
			if onlyErrorCause(err, ErrAuthorizationChanged) {
				continue
			}
			if err != nil {
				return empty, err
			}
		}
		if binding.Managed {
			atomic.PolicyReadFence, err = s.authorizeIntentReadWithFence(ctx, request.ActorID, request.TenantID, binding.Policy.ResourceID, fence)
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

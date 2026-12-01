package controller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"strings"
	"unicode/utf8"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

type EgressTargetReadRequest struct{ TenantID, EgressID, ActorID string }
type EgressTargetRecord struct {
	CurrentIntentRecord
	PlanHash    string
	Compilation []byte
}
type EgressTargetPreview struct {
	Compilation     []byte
	PlanHash        string
	InputGeneration uint64
}
type egressTargetReadStore interface {
	LookupEgressTarget(context.Context, AtomicIntentRead, string) (EgressTargetRecord, bool, error)
}
type egressTargetPreviewStore interface {
	PreviewEgressTargetCompilation(context.Context, AtomicCommit) (EgressTargetPreview, error)
}
type egressTargetSourceAuthorizer interface {
	AuthorizeInventoryCatalog(context.Context, string, domain.InventoryCatalogQuery) (CommitAuthorization, error)
	AuthorizeInventoryObservationRead(context.Context, string, string, string) (CommitAuthorization, error)
}

// Selecting a candidate requires its independently scoped catalogue grant
// and the observed node grant, in addition to changing the stable target.
func (s *CommitService) authorizeEgressTargetInputs(ctx context.Context, actor string, target domain.EgressTargetIntent, expected domain.AuthFencePreconditions) (domain.AuthFencePreconditions, domain.AuthFencePreconditions, error) {
	var empty domain.AuthFencePreconditions
	auth, ok := s.authorizer.(egressTargetSourceAuthorizer)
	if !ok {
		return empty, empty, ErrServiceNotConfigured
	}
	query := domain.InventoryCatalogQuery{Kind: domain.InventoryCatalogEgresses, TenantID: target.TenantID, ResourceID: target.Input.ResourceID}
	operations := []struct {
		resource, operation string
		obtain              func() (CommitAuthorization, error)
	}{
		{query.AuthorizationResource(), query.Operation(), func() (CommitAuthorization, error) { return auth.AuthorizeInventoryCatalog(ctx, actor, query) }},
		{target.Interface.Scope.NodeID, domain.AuthOperationInventoryObservationRead, func() (CommitAuthorization, error) {
			return auth.AuthorizeInventoryObservationRead(ctx, actor, target.TenantID, target.Interface.Scope.NodeID)
		}},
	}
	var fences [2]domain.AuthFencePreconditions
	for index, operation := range operations {
		grant, err := operation.obtain()
		if ctx.Err() != nil {
			return empty, empty, ctx.Err()
		}
		if err != nil {
			if grant == (CommitAuthorization{}) && onlyErrorCause(err, ErrForbidden) {
				return empty, empty, ErrForbidden
			}
			return empty, empty, ErrAuthorizationUnknown
		}
		fence, err := AuthorizeFenceUse(grant.Fence, grant.Epoch, domain.AuthUseRequest{TenantID: target.TenantID, ActorID: actor, ResourceID: operation.resource, Operation: operation.operation}, grant.Decision)
		if err != nil {
			return empty, empty, ErrAuthorizationUnknown
		}
		if fence != expected {
			return empty, empty, ErrAuthorizationChanged
		}
		fences[index] = fence
	}
	return fences[0], fences[1], nil
}

func (s *CommitService) GetEgressTarget(ctx context.Context, request EgressTargetReadRequest) (EgressTargetRecord, error) {
	var empty EgressTargetRecord
	if s == nil || isNilCommitDependency(s.store) || isNilCommitDependency(s.authorizer) {
		return empty, ErrServiceNotConfigured
	}
	if ctx == nil || !(domain.EgressTargetScope{TenantID: request.TenantID, EgressID: request.EgressID}).Valid() || len(request.ActorID) > MaxCommitIDBytes || !utf8.ValidString(request.ActorID) || strings.TrimSpace(request.ActorID) == "" {
		return empty, ErrInvalidRequest
	}
	store, ok := s.store.(egressTargetReadStore)
	if !ok {
		return empty, ErrServiceNotConfigured
	}
	read, ok := s.authorizer.(IntentReadAuthorizer)
	if !ok {
		return empty, ErrServiceNotConfigured
	}
	resource := domain.EgressTargetResourceID(request.TenantID, request.EgressID)
	for range 2 {
		if ctx.Err() != nil {
			return empty, ctx.Err()
		}
		grant, err := read.AuthorizeIntentRead(ctx, request.ActorID, request.TenantID, resource)
		if ctx.Err() != nil {
			return empty, ctx.Err()
		}
		if err != nil {
			if grant == (CommitAuthorization{}) && onlyErrorCause(err, ErrForbidden) {
				return empty, ErrForbidden
			}
			return empty, ErrAuthorizationUnknown
		}
		fence, err := AuthorizeFenceUse(grant.Fence, grant.Epoch, domain.AuthUseRequest{TenantID: request.TenantID, ActorID: request.ActorID, ResourceID: resource, Operation: IntentReadOperation}, grant.Decision)
		if err != nil {
			return empty, ErrAuthorizationUnknown
		}
		record, found, err := store.LookupEgressTarget(ctx, AtomicIntentRead{TenantID: request.TenantID, ResourceID: resource, AuthorizationFence: fence}, request.EgressID)
		if ctx.Err() != nil {
			return empty, ctx.Err()
		}
		if err != nil {
			if found || !reflect.DeepEqual(record, empty) {
				return empty, ErrOutcomeUnknown
			}
			if onlyErrorCause(err, ErrAuthorizationChanged) {
				continue
			}
			return empty, err
		}
		if !found {
			if !reflect.DeepEqual(record, empty) {
				return empty, ErrOutcomeUnknown
			}
			return empty, ErrIntentNotFound
		}
		plan, err := compiler.VerifyEgressTargetRelease(record.Compilation, request.TenantID, resource, record.PlanHash)
		digest := sha256.Sum256(record.Content)
		if err != nil || record.TenantID != request.TenantID || record.ResourceID != resource || record.Revision == 0 || plan.Revision != record.Revision || plan.Resolved.Intent.EgressID != request.EgressID || !bytes.Equal(plan.CandidateJSON, record.Content) || record.Digest != hex.EncodeToString(digest[:]) {
			return empty, ErrOutcomeUnknown
		}
		record.Content, record.Compilation = bytes.Clone(record.Content), bytes.Clone(record.Compilation)
		return record, nil
	}
	return empty, ErrAuthorizationChanged
}

func (s *CommitService) PreviewEgressTarget(ctx context.Context, request PreviewIntentRequest) (EgressTargetPreview, error) {
	var empty EgressTargetPreview
	if s == nil || isNilCommitDependency(s.store) || isNilCommitDependency(s.authorizer) {
		return empty, ErrServiceNotConfigured
	}
	if ctx == nil || (request.ExpectedRevision == 0) != request.CreateIfAbsent || len(request.Candidate) == 0 || len(request.Candidate) > compiler.MaxEgressTargetIntentBytes {
		return empty, ErrInvalidRequest
	}
	for _, id := range []string{request.TenantID, request.ResourceID, request.ActorID} {
		if len(id) > MaxCommitIDBytes || !utf8.ValidString(id) || strings.TrimSpace(id) == "" {
			return empty, ErrInvalidRequest
		}
	}
	content := bytes.Clone(request.Candidate)
	target, err := compiler.ParseEgressTargetIntent(request.TenantID, content)
	if err != nil || request.ResourceID != domain.EgressTargetResourceID(target.TenantID, target.EgressID) {
		return empty, ErrInvalidRequest
	}
	store, ok := s.store.(egressTargetPreviewStore)
	if !ok {
		return empty, ErrServiceNotConfigured
	}
	for range 2 {
		if ctx.Err() != nil {
			return empty, ctx.Err()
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
		atomic := AtomicCommit{TenantID: request.TenantID, ResourceID: request.ResourceID, ActorID: request.ActorID, ExpectedRevision: request.ExpectedRevision, Content: bytes.Clone(content), AuthorizationFence: fence}
		if request.ExpectedRevision != 0 {
			atomic.BaselineReadFence, err = s.authorizeIntentReadWithFence(ctx, request.ActorID, request.TenantID, request.ResourceID, fence)
			if onlyErrorCause(err, ErrAuthorizationChanged) {
				continue
			}
			if err != nil {
				return empty, err
			}
		}
		atomic.EgressInputReadFence, atomic.EgressObservationReadFence, err = s.authorizeEgressTargetInputs(ctx, request.ActorID, target, fence)
		if onlyErrorCause(err, ErrAuthorizationChanged) {
			continue
		}
		if err != nil {
			return empty, err
		}
		preview, err := store.PreviewEgressTargetCompilation(ctx, atomic)
		if ctx.Err() != nil {
			return empty, ctx.Err()
		}
		if err != nil {
			if len(preview.Compilation) != 0 || preview.PlanHash != "" || preview.InputGeneration != 0 {
				return empty, ErrOutcomeUnknown
			}
			if onlyErrorCause(err, ErrAuthorizationChanged) {
				continue
			}
			return empty, err
		}
		plan, err := compiler.VerifyEgressTargetRelease(preview.Compilation, request.TenantID, request.ResourceID, preview.PlanHash)
		if err != nil || plan.Revision != request.ExpectedRevision+1 || !bytes.Equal(plan.CandidateJSON, content) || preview.InputGeneration != target.Input.Generation {
			return empty, ErrOutcomeUnknown
		}
		preview.Compilation = bytes.Clone(preview.Compilation)
		return preview, nil
	}
	return empty, ErrAuthorizationChanged
}

package controller

import (
	"bytes"
	"context"
	"strings"
	"unicode/utf8"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

type ObjectLibraryReadRequest struct {
	TenantID, LibraryID, ActorID string
}

type ObjectLibraryRecord struct {
	CurrentIntentRecord
	Library domain.ObjectLibraryIntent
}

type objectLibraryReadStore interface {
	LookupObjectLibrary(context.Context, AtomicIntentRead, string) (CurrentIntentRecord, bool, error)
}

type objectLibraryCurrentAdapter struct {
	store     objectLibraryReadStore
	libraryID string
}

func (a objectLibraryCurrentAdapter) LookupCurrentIntent(ctx context.Context, request AtomicIntentRead) (CurrentIntentRecord, bool, error) {
	return a.store.LookupObjectLibrary(ctx, request, a.libraryID)
}

// Reuse the current-intent authorization/retry contract, with the typed
// store validating complete object configuration and absence provenance.
func (s *CommitService) GetObjectLibrary(ctx context.Context, request ObjectLibraryReadRequest) (ObjectLibraryRecord, error) {
	if s == nil || isNilCommitDependency(s.store) || isNilCommitDependency(s.authorizer) {
		return ObjectLibraryRecord{}, ErrServiceNotConfigured
	}
	if !(domain.ObjectLibraryScope{TenantID: request.TenantID, LibraryID: request.LibraryID}).Valid() {
		return ObjectLibraryRecord{}, ErrInvalidRequest
	}
	store, ok := s.store.(objectLibraryReadStore)
	if !ok {
		return ObjectLibraryRecord{}, ErrServiceNotConfigured
	}
	read, ok := s.authorizer.(IntentReadAuthorizer)
	if !ok {
		return ObjectLibraryRecord{}, ErrServiceNotConfigured
	}
	service, err := NewCurrentIntentService(objectLibraryCurrentAdapter{store: store, libraryID: request.LibraryID}, read)
	if err != nil {
		return ObjectLibraryRecord{}, err
	}
	resource := domain.ObjectLibraryResourceID(request.TenantID, request.LibraryID)
	record, err := service.Get(ctx, CurrentIntentRequest{TenantID: request.TenantID, ResourceID: resource, ActorID: request.ActorID})
	if err != nil {
		return ObjectLibraryRecord{}, err
	}
	library, err := compiler.ParseObjectLibraryIntent(request.TenantID, record.Content)
	if err != nil || library.LibraryID != request.LibraryID {
		return ObjectLibraryRecord{}, ErrOutcomeUnknown
	}
	return ObjectLibraryRecord{CurrentIntentRecord: record, Library: library}, nil
}

type ObjectLibraryPreview struct {
	Compilation     []byte
	PlanHash        string
	InputGeneration uint64
}

type objectLibraryPreviewStore interface {
	PreviewObjectLibraryCompilation(context.Context, AtomicCommit) (ObjectLibraryPreview, error)
}

func (s *CommitService) PreviewObjectLibrary(ctx context.Context, request PreviewIntentRequest) (ObjectLibraryPreview, error) {
	var empty ObjectLibraryPreview
	if s == nil || isNilCommitDependency(s.store) || isNilCommitDependency(s.authorizer) {
		return empty, ErrServiceNotConfigured
	}
	if ctx == nil || (request.ExpectedRevision == 0) != request.CreateIfAbsent || len(request.Candidate) == 0 || len(request.Candidate) > compiler.MaxObjectLibraryIntentBytes {
		return empty, ErrInvalidRequest
	}
	for _, id := range []string{request.TenantID, request.ResourceID, request.ActorID} {
		if len(id) > MaxCommitIDBytes || !utf8.ValidString(id) || strings.TrimSpace(id) == "" {
			return empty, ErrInvalidRequest
		}
	}
	content := bytes.Clone(request.Candidate)
	library, err := compiler.ParseObjectLibraryIntent(request.TenantID, content)
	if err != nil || request.ResourceID != domain.ObjectLibraryResourceID(library.TenantID, library.LibraryID) {
		return empty, ErrInvalidRequest
	}
	store, ok := s.store.(objectLibraryPreviewStore)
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
		preview, err := store.PreviewObjectLibraryCompilation(ctx, atomic)
		if canceled := ctx.Err(); canceled != nil {
			return empty, canceled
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
		compiled, err := compiler.VerifyObjectLibraryRelease(preview.Compilation, request.TenantID, request.ResourceID, preview.PlanHash)
		if err != nil || compiled.Revision != request.ExpectedRevision+1 || !bytes.Equal(compiled.CandidateJSON, content) || preview.InputGeneration == 0 || compiled.Source == nil || compiled.Source.Version != compiler.ObjectLibrarySourcesSnapshotVersion(request.ResourceID, preview.InputGeneration) {
			return empty, ErrOutcomeUnknown
		}
		preview.Compilation = bytes.Clone(preview.Compilation)
		return preview, nil
	}
	return empty, ErrAuthorizationChanged
}

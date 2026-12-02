package objects

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"reflect"
	"strings"
	"unicode"
	"unicode/utf8"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	"google.golang.org/protobuf/proto"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
	"switchyard/internal/service/planerror"
)

const MaxRequestBytes = 512 << 10
const MaxResponseBytes = 4 << 20

type Operations interface {
	GetObjectLibrarySources(context.Context, controller.CurrentIntentRequest) (domain.ObjectLibrarySourcesRegistration, error)
	GetObjectLibrary(context.Context, controller.ObjectLibraryReadRequest) (controller.ObjectLibraryRecord, error)
	PreviewObjectLibrary(context.Context, controller.PreviewIntentRequest) (controller.ObjectLibraryPreview, error)
	SubmitObjectLibrary(context.Context, controller.CommitRequest) (controller.CommitResult, error)
}

func (s *Service) sources(ctx context.Context, in *v1.GetObjectLibrarySourcesRequest) (*v1.GetObjectLibrarySourcesResponse, error) {
	if in == nil || !knownMessage(in.ProtoReflect()) || !(domain.ObjectLibraryScope{TenantID: in.TenantId, LibraryID: in.LibraryId}).Valid() {
		return nil, invalid()
	}
	p, err := s.principal(ctx)
	if err != nil {
		return nil, err
	}
	resource := domain.ObjectLibraryResourceID(in.TenantId, in.LibraryId)
	result, err := s.operations.GetObjectLibrarySources(ctx, controller.CurrentIntentRequest{TenantID: in.TenantId, ResourceID: resource, ActorID: p.ID})
	if ctx.Err() != nil {
		return nil, unavailable("OBJECT_LIBRARY_SOURCES_UNAVAILABLE")
	}
	if err != nil {
		return nil, mapError(err)
	}
	if result.TenantID != in.TenantId || result.LibraryID != in.LibraryId || result.Generation == 0 {
		return nil, unavailable("OBJECT_LIBRARY_SOURCES_UNAVAILABLE")
	}
	out := &v1.GetObjectLibrarySourcesResponse{TenantId: in.TenantId, LibraryId: in.LibraryId, ResourceId: resource, SourceGeneration: result.Generation, Sources: make([]*v1.ObjectLibrarySourceOption, 0, len(result.Sources.Sources))}
	for _, source := range result.Sources.Sources {
		out.Sources = append(out.Sources, &v1.ObjectLibrarySourceOption{Reference: &v1.ObjectLibraryRuleSource{SourceId: source.SourceID, GroupId: source.GroupID, UpstreamVersion: source.UpstreamVersion, UpstreamSha256: source.UpstreamDigest}, Format: source.Format, ImportedAt: source.ImportedAt, PrefixCount: uint32(len(source.Prefixes))})
	}
	if proto.Size(out) > MaxResponseBytes {
		return nil, unavailable("RESPONSE_UNAVAILABLE")
	}
	return out, nil
}

type Service struct {
	auth       inventory.Authenticator
	operations Operations
	slots      chan struct{}
}

func New(auth inventory.Authenticator, operations Operations) (*Service, error) {
	if nilValue(auth) || nilValue(operations) {
		return nil, fmt.Errorf("authenticator and object operations are required")
	}
	return &Service{auth: auth, operations: operations, slots: make(chan struct{}, 8)}, nil
}

func (s *Service) principal(ctx context.Context) (inventory.Principal, error) {
	var empty inventory.Principal
	if s == nil || nilValue(s.auth) || nilValue(s.operations) || s.slots == nil || ctx == nil || ctx.Err() != nil {
		return empty, unavailable("SERVICE_UNAVAILABLE")
	}
	p, err := s.auth.Authenticate(ctx)
	if ctx.Err() != nil || err != nil && p != empty {
		return empty, unavailable("AUTHENTICATION_UNAVAILABLE")
	}
	if onlyCause(err, inventory.ErrUnauthenticated) || err == nil && strings.TrimSpace(p.ID) == "" {
		return empty, kerrors.Unauthorized("UNAUTHENTICATED", "Authentication is required")
	}
	if err != nil || !validID(p.ID) {
		return empty, unavailable("AUTHENTICATION_UNAVAILABLE")
	}
	return p, nil
}

func (s *Service) get(ctx context.Context, in *v1.GetObjectLibraryRequest) (*v1.GetObjectLibraryResponse, error) {
	if in == nil || !knownMessage(in.ProtoReflect()) || !(domain.ObjectLibraryScope{TenantID: in.TenantId, LibraryID: in.LibraryId}).Valid() {
		return nil, invalid()
	}
	p, err := s.principal(ctx)
	if err != nil {
		return nil, err
	}
	result, err := s.operations.GetObjectLibrary(ctx, controller.ObjectLibraryReadRequest{TenantID: in.TenantId, LibraryID: in.LibraryId, ActorID: p.ID})
	if ctx.Err() != nil || err != nil && !reflect.DeepEqual(result, controller.ObjectLibraryRecord{}) {
		return nil, unavailable("OBJECT_LIBRARY_UNAVAILABLE")
	}
	if err != nil {
		return nil, mapError(err)
	}
	library, err := compiler.ParseObjectLibraryIntent(in.TenantId, result.Content)
	if err != nil || library.LibraryID != in.LibraryId || result.TenantID != in.TenantId || result.ResourceID != domain.ObjectLibraryResourceID(in.TenantId, in.LibraryId) || result.Revision == 0 || result.Digest != contentDigest(result.Content) || !reflect.DeepEqual(result.Library, library) {
		return nil, unavailable("OBJECT_LIBRARY_UNAVAILABLE")
	}
	out := &v1.GetObjectLibraryResponse{TenantId: in.TenantId, LibraryId: in.LibraryId, ResourceId: result.ResourceID, Revision: result.Revision, ContentDigest: result.Digest, Library: configProto(library)}
	if proto.Size(out) > MaxResponseBytes {
		return nil, unavailable("RESPONSE_UNAVAILABLE")
	}
	return out, nil
}

func (s *Service) preview(ctx context.Context, in *v1.PreviewObjectLibraryRequest) (*v1.PreviewObjectLibraryResponse, error) {
	if in == nil || !knownMessage(in.ProtoReflect()) {
		return nil, invalid()
	}
	library, raw, err := configDomain(in.TenantId, in.LibraryId, in.Library)
	if err != nil {
		return nil, err
	}
	request := controller.PreviewIntentRequest{TenantID: in.TenantId, ResourceID: domain.ObjectLibraryResourceID(in.TenantId, in.LibraryId), Candidate: raw}
	switch condition := in.Precondition.(type) {
	case *v1.PreviewObjectLibraryRequest_CreateIfAbsent:
		if condition == nil || !condition.CreateIfAbsent {
			return nil, invalid()
		}
		request.CreateIfAbsent = true
	case *v1.PreviewObjectLibraryRequest_ExpectedRevision:
		if condition == nil || condition.ExpectedRevision == 0 {
			return nil, invalid()
		}
		request.ExpectedRevision = condition.ExpectedRevision
	default:
		return nil, invalid()
	}
	p, err := s.principal(ctx)
	if err != nil {
		return nil, err
	}
	request.ActorID = p.ID
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		return nil, kerrors.New(429, "PREVIEW_BUSY", "Preview capacity is busy")
	}
	result, err := s.operations.PreviewObjectLibrary(ctx, request)
	if ctx.Err() != nil || err != nil && (len(result.Compilation) != 0 || result.PlanHash != "" || result.InputGeneration != 0) {
		return nil, unavailable("OUTCOME_UNKNOWN")
	}
	if err != nil {
		return nil, mapError(err)
	}
	plan, err := compiler.VerifyObjectLibraryRelease(result.Compilation, in.TenantId, request.ResourceID, result.PlanHash)
	if err != nil || plan.Revision != request.ExpectedRevision+1 || !bytes.Equal(plan.CandidateJSON, raw) || result.InputGeneration == 0 || plan.Source == nil || plan.Source.Version != compiler.ObjectLibrarySourcesSnapshotVersion(request.ResourceID, result.InputGeneration) {
		return nil, unavailable("OUTCOME_UNKNOWN")
	}
	out := &v1.PreviewObjectLibraryResponse{ResourceId: request.ResourceID, BaselineRevision: request.ExpectedRevision, CandidateDigest: contentDigest(raw), PlanHash: result.PlanHash, SourceGeneration: result.InputGeneration,
		SourceSnapshotDigest: plan.Source.Digest, After: configProto(library), Effect: v1.ObjectLibraryEffect_OBJECT_LIBRARY_EFFECT_CONFIGURATION_ONLY}
	var before *domain.ObjectLibraryIntent
	if plan.Baseline != nil {
		parsed, err := compiler.ParseObjectLibraryIntent(in.TenantId, plan.Baseline.Content)
		if err != nil {
			return nil, unavailable("OUTCOME_UNKNOWN")
		}
		before = &parsed
		out.Before, out.BaselineDigest = configProto(parsed), plan.Baseline.Digest
	}
	out.Changes = groupChanges(before, library)
	if proto.Size(out) > MaxResponseBytes {
		return nil, unavailable("RESPONSE_UNAVAILABLE")
	}
	return out, nil
}

func (s *Service) submit(ctx context.Context, in *v1.SubmitObjectLibraryRequest) (*v1.SubmitObjectLibraryResponse, error) {
	if in == nil || !knownMessage(in.ProtoReflect()) || !validID(in.RequestId) || !validID(in.IdempotencyKey) || !validDigest(in.PlanHash) {
		return nil, invalid()
	}
	_, raw, err := configDomain(in.TenantId, in.LibraryId, in.Library)
	if err != nil {
		return nil, err
	}
	request := controller.CommitRequest{TenantID: in.TenantId, ResourceID: domain.ObjectLibraryResourceID(in.TenantId, in.LibraryId), RequestID: in.RequestId, IdempotencyKey: in.IdempotencyKey, PlanHash: in.PlanHash, Content: raw}
	switch condition := in.Precondition.(type) {
	case *v1.SubmitObjectLibraryRequest_CreateIfAbsent:
		if condition == nil || !condition.CreateIfAbsent {
			return nil, invalid()
		}
		request.Precondition = controller.CreateIfAbsent
	case *v1.SubmitObjectLibraryRequest_ExpectedRevision:
		if condition == nil || condition.ExpectedRevision == 0 {
			return nil, invalid()
		}
		request.Precondition, request.ExpectedRevision = controller.UpdateRevision, condition.ExpectedRevision
	default:
		return nil, invalid()
	}
	p, err := s.principal(ctx)
	if err != nil {
		return nil, err
	}
	request.ActorID = p.ID
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		return nil, kerrors.New(429, "SUBMIT_BUSY", "Submission capacity is busy; retry the same request")
	}
	result, err := s.operations.SubmitObjectLibrary(ctx, request)
	if ctx.Err() != nil || err != nil && result != (controller.CommitResult{}) {
		return nil, unavailable("OUTCOME_UNKNOWN")
	}
	if err != nil {
		return nil, mapError(err)
	}
	if result.Revision == 0 || result.Revision != request.ExpectedRevision+1 || !validID(result.WorkID) {
		return nil, unavailable("OUTCOME_UNKNOWN")
	}
	return &v1.SubmitObjectLibraryResponse{ResourceId: request.ResourceID, Revision: result.Revision, WorkId: result.WorkID}, nil
}

func contentDigest(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }

func mapError(err error) error {
	switch {
	case onlyCause(err, domain.ErrObjectLibraryArchived):
		return kerrors.Conflict("OBJECT_LIBRARY_ARCHIVED", "The object library is archived")
	case onlyCause(err, controller.ErrInvalidRequest):
		return invalid()
	case onlyCause(err, controller.ErrForbidden):
		return kerrors.Forbidden("PERMISSION_DENIED", "Access is denied")
	case onlyCause(err, controller.ErrIntentNotFound):
		return kerrors.NotFound("OBJECT_LIBRARY_NOT_FOUND", "Object library was not found")
	case onlyCause(err, controller.ErrRevisionConflict):
		return kerrors.Conflict("REVISION_CONFLICT", "Revision conflict")
	case onlyCause(err, controller.ErrIdempotencyConflict):
		return kerrors.Conflict("IDEMPOTENCY_CONFLICT", "Idempotency key conflict")
	case onlyCause(err, controller.ErrPlanConflict):
		return kerrors.Conflict("PLAN_CONFLICT", "A current object library preview is required")
	case onlyCause(err, controller.ErrPlanRejected):
		return planerror.Rejected(err)
	case onlyCause(err, controller.ErrAuthorizationChanged), onlyCause(err, controller.ErrAuthorizationUnknown):
		return unavailable("AUTHORIZATION_UNAVAILABLE")
	default:
		return unavailable("OUTCOME_UNKNOWN")
	}
}

func invalid() error {
	return kerrors.BadRequest("INVALID_REQUEST", "A valid exact object library request is required")
}
func unavailable(reason string) error {
	return kerrors.ServiceUnavailable(reason, "Object library unavailable; retry uncertain submissions with the same request and idempotency key")
}
func validID(value string) bool {
	return value != "" && len(value) <= controller.MaxCommitIDBytes && utf8.ValidString(value) && strings.TrimSpace(value) == value && !strings.ContainsFunc(value, unicode.IsControl)
}
func validDigest(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
func nilValue(value any) bool {
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	}
	return false
}
func onlyCause(err, target error) bool {
	for depth := 0; err != nil && depth < 32; depth++ {
		if err == target {
			return true
		}
		if many, ok := err.(interface{ Unwrap() []error }); ok {
			causes := many.Unwrap()
			if len(causes) != 1 {
				return false
			}
			err = causes[0]
			continue
		}
		if one, ok := err.(interface{ Unwrap() error }); ok {
			err = one.Unwrap()
			continue
		}
		return false
	}
	return false
}

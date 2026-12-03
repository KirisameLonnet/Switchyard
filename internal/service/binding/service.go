// Package binding exposes the generated, scoped role binding transport.
package binding

import (
	"bytes"
	"context"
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

const MaxRequestBytes = 128 << 10
const MaxResponseBytes = 4 << 20

type Operations interface {
	GetRoleBinding(context.Context, controller.RoleBindingReadRequest) (controller.RoleBindingRecord, error)
	PreviewRoleBinding(context.Context, controller.PreviewIntentRequest) (controller.RoleBindingPreview, error)
	SubmitRoleBinding(context.Context, controller.CommitRequest) (controller.CommitResult, error)
}

type Service struct {
	auth       inventory.Authenticator
	operations Operations
	work       WorkReader
	device     func() DeviceSummaryReader
	slots      chan struct{}
}

type DeviceSummaryReader func(context.Context, string, domain.RoleBindingSubject) (*v1.RegisteredDevicePolicySummary, error)

type WorkReader interface {
	GetCommitWorkForActor(context.Context, string, *v1.GetCommitWorkRequest) (*v1.GetCommitWorkResponse, error)
}

func (s *Service) WithDeviceSummary(reader func() DeviceSummaryReader) {
	s.device = reader
}

func New(auth inventory.Authenticator, operations Operations, work ...WorkReader) (*Service, error) {
	if nilValue(auth) || nilValue(operations) {
		return nil, fmt.Errorf("authenticator and binding operations are required")
	}
	s := &Service{auth: auth, operations: operations, slots: make(chan struct{}, 8)}
	if len(work) > 0 {
		s.work = work[0]
	}
	return s, nil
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

func (s *Service) get(ctx context.Context, in *v1.GetRoleBindingRequest) (*v1.GetRoleBindingResponse, error) {
	if in == nil || !knownMessage(in.ProtoReflect()) {
		return nil, invalid()
	}
	subject := domain.RoleBindingSubject{TenantID: in.TenantId, NodeID: in.NodeId, IngressPointID: in.IngressPointId, SubjectID: in.SubjectId}
	if !subject.Valid() {
		return nil, invalid()
	}
	p, err := s.principal(ctx)
	if err != nil {
		return nil, err
	}
	return s.getForActor(ctx, subject, p.ID)
}

func (s *Service) getForActor(ctx context.Context, subject domain.RoleBindingSubject, actor string) (*v1.GetRoleBindingResponse, error) {
	result, err := s.operations.GetRoleBinding(ctx, controller.RoleBindingReadRequest{Subject: subject, ActorID: actor})
	if ctx.Err() != nil || err != nil && !reflect.DeepEqual(result, controller.RoleBindingRecord{}) {
		return nil, unavailable("BINDING_UNAVAILABLE")
	}
	if err != nil {
		return nil, mapError(err)
	}
	if result.ResourceID != domain.RoleBindingResourceID(subject) || result.Binding.Subject != subject || !result.Binding.Valid() || result.Revision == 0 && (result.Digest != "" || result.Binding.Managed) || result.Revision != 0 && !validDigest(result.Digest) {
		return nil, unavailable("BINDING_UNAVAILABLE")
	}
	return &v1.GetRoleBindingResponse{Subject: subjectProto(subject), ResourceId: result.ResourceID, Revision: result.Revision, ContentDigest: result.Digest, Binding: configProto(result.Binding), WorkId: result.WorkID,
		RegisteredManagement: managementProto(result.RegisteredManagement), InputGeneration: result.InputGeneration, OptionsState: result.OptionsState}, nil
}

func (s *Service) preview(ctx context.Context, in *v1.PreviewRoleBindingRequest) (*v1.PreviewRoleBindingResponse, error) {
	if in == nil || !knownMessage(in.ProtoReflect()) {
		return nil, invalid()
	}
	subject := domain.RoleBindingSubject{TenantID: in.TenantId, NodeID: in.NodeId, IngressPointID: in.IngressPointId, SubjectID: in.SubjectId}
	_, content, err := configIntent(subject, in.Binding)
	if err != nil {
		return nil, err
	}
	create := false
	revision := uint64(0)
	switch p := in.Precondition.(type) {
	case *v1.PreviewRoleBindingRequest_CreateIfAbsent:
		if p == nil || !p.CreateIfAbsent {
			return nil, invalid()
		}
		create = true
	case *v1.PreviewRoleBindingRequest_ExpectedRevision:
		if p == nil || p.ExpectedRevision == 0 {
			return nil, invalid()
		}
		revision = p.ExpectedRevision
	default:
		return nil, invalid()
	}
	p, err := s.principal(ctx)
	if err != nil {
		return nil, err
	}
	select {
	case s.slots <- struct{}{}:
	default:
		return nil, unavailable("PREVIEW_UNAVAILABLE")
	}
	defer func() { <-s.slots }()
	resource := domain.RoleBindingResourceID(subject)
	result, err := s.operations.PreviewRoleBinding(ctx, controller.PreviewIntentRequest{TenantID: subject.TenantID, ResourceID: resource, ActorID: p.ID, ExpectedRevision: revision, CreateIfAbsent: create, Candidate: content})
	if ctx.Err() != nil || err != nil && !reflect.DeepEqual(result, controller.RoleBindingPreview{}) {
		return nil, unavailable("PREVIEW_UNAVAILABLE")
	}
	if err != nil {
		return nil, mapError(err)
	}
	compiled, err := compiler.VerifyRoleBindingRelease(result.Compilation, subject.TenantID, resource, result.PlanHash)
	if err != nil || compiled.IR.Revision != revision+1 || !bytes.Equal(compiled.IR.BindingJSON, content) {
		return nil, unavailable("PREVIEW_UNAVAILABLE")
	}
	change, err := domain.AssessRoleBindingChange(compiled.IR.Baseline, revision, compiled.IR.Binding)
	if err != nil {
		return nil, unavailable("PREVIEW_UNAVAILABLE")
	}
	change.ExistingConnections = compiled.IR.ConnectionEffect
	if !reflect.DeepEqual(change, result.Change) {
		return nil, unavailable("PREVIEW_UNAVAILABLE")
	}
	out := &v1.PreviewRoleBindingResponse{Subject: subjectProto(subject), ResourceId: resource, ExpectedRevision: revision, CandidateDigest: change.AfterDigest, PlanHash: result.PlanHash, Difference: differenceProto(change), InputGeneration: compiled.IR.InputGeneration, InputDigest: compiled.IR.CompilationInputsSHA256}
	for index, native := range compiled.NativePlans {
		program := native.Program
		out.NativeChanges = append(out.NativeChanges, &v1.RoleBindingNativeChange{NodeId: program.NodeID, NamespaceId: program.NetworkNamespaceID, Platform: "linux", NativeVersion: program.NFTVersion, LeaseId: program.LeaseID, Table: program.Table, Chain: program.Chain, ExpectedBaseDigest: program.ExpectedBaseDigest, Stage: string(compiled.Steps[index].Stage), NativeJson: append([]byte(nil), native.NFTBatch...)})
	}
	if proto.Size(out) > MaxResponseBytes {
		return nil, unavailable("PREVIEW_UNAVAILABLE")
	}
	return out, nil
}

func (s *Service) submit(ctx context.Context, in *v1.SubmitRoleBindingRequest) (*v1.SubmitRoleBindingResponse, error) {
	if in == nil || !knownMessage(in.ProtoReflect()) || !validID(in.RequestId) || !validID(in.IdempotencyKey) || !validDigest(in.PlanHash) {
		return nil, invalid()
	}
	subject := domain.RoleBindingSubject{TenantID: in.TenantId, NodeID: in.NodeId, IngressPointID: in.IngressPointId, SubjectID: in.SubjectId}
	_, content, err := configIntent(subject, in.Binding)
	if err != nil {
		return nil, err
	}
	condition := controller.CreateIfAbsent
	revision := uint64(0)
	switch p := in.Precondition.(type) {
	case *v1.SubmitRoleBindingRequest_CreateIfAbsent:
		if p == nil || !p.CreateIfAbsent {
			return nil, invalid()
		}
	case *v1.SubmitRoleBindingRequest_ExpectedRevision:
		if p == nil || p.ExpectedRevision == 0 {
			return nil, invalid()
		}
		condition = controller.UpdateRevision
		revision = p.ExpectedRevision
	default:
		return nil, invalid()
	}
	p, err := s.principal(ctx)
	if err != nil {
		return nil, err
	}
	resource := domain.RoleBindingResourceID(subject)
	result, err := s.operations.SubmitRoleBinding(ctx, controller.CommitRequest{TenantID: subject.TenantID, ResourceID: resource, ActorID: p.ID, RequestID: in.RequestId, IdempotencyKey: in.IdempotencyKey, Precondition: condition, ExpectedRevision: revision, Content: content, PlanHash: in.PlanHash})
	if ctx.Err() != nil || err != nil && result != (controller.CommitResult{}) {
		return nil, unavailable("OUTCOME_UNKNOWN")
	}
	if err != nil {
		return nil, mapError(err)
	}
	if result.Revision == 0 || condition == controller.UpdateRevision && result.Revision <= revision || !validID(result.WorkID) {
		return nil, unavailable("OUTCOME_UNKNOWN")
	}
	return &v1.SubmitRoleBindingResponse{Revision: result.Revision, WorkId: result.WorkID, ResourceId: resource}, nil
}

func mapError(err error) error {
	switch {
	case onlyCause(err, controller.ErrInvalidRequest):
		return invalid()
	case onlyCause(err, controller.ErrForbidden):
		return kerrors.Forbidden("PERMISSION_DENIED", "Access is denied")
	case onlyCause(err, controller.ErrIntentNotFound):
		return kerrors.NotFound("BINDING_NOT_FOUND", "Registered role was not found")
	case onlyCause(err, controller.ErrRevisionConflict):
		return kerrors.Conflict("REVISION_CONFLICT", "Revision conflict")
	case onlyCause(err, controller.ErrIdempotencyConflict):
		return kerrors.Conflict("IDEMPOTENCY_CONFLICT", "Idempotency key conflict")
	case onlyCause(err, controller.ErrPlanConflict):
		return kerrors.Conflict("PLAN_CONFLICT", "A current binding preview is required")
	case onlyCause(err, controller.ErrPlanRejected):
		return planerror.Rejected(err)
	case onlyCause(err, controller.ErrAuthorizationChanged), onlyCause(err, controller.ErrAuthorizationUnknown):
		return unavailable("AUTHORIZATION_UNAVAILABLE")
	default:
		return unavailable("OUTCOME_UNKNOWN")
	}
}

func invalid() error {
	return kerrors.BadRequest("INVALID_REQUEST", "A valid exact role binding request is required")
}
func unavailable(reason string) error {
	return kerrors.ServiceUnavailable(reason, "Binding unavailable; retry uncertain submissions with the same idempotency key and request")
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

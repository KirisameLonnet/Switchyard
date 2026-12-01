package audit

import (
	"context"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	kerrors "github.com/go-kratos/kratos/v2/errors"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
)

type Service struct {
	v1.UnimplementedAuditServiceServer
	auth  inventory.Authenticator
	query *controller.AuditQueryService
}

func New(auth inventory.Authenticator, query *controller.AuditQueryService) (*Service, error) {
	if auth == nil || query == nil {
		return nil, controller.ErrServiceNotConfigured
	}
	return &Service{auth: auth, query: query}, nil
}

func (s *Service) ListAuditEvents(ctx context.Context, in *v1.ListAuditEventsRequest) (*v1.ListAuditEventsResponse, error) {
	if in == nil || len(in.ProtoReflect().GetUnknown()) != 0 {
		return nil, invalid()
	}
	scope, err := s.scope(ctx, in.TenantId, in.ResourceId)
	if err != nil {
		return nil, err
	}
	events, next, err := s.query.List(ctx, scope, in.PageSize, in.PageToken)
	if err != nil {
		return nil, mapError(err)
	}
	out := &v1.ListAuditEventsResponse{NextPageToken: next, Events: make([]*v1.AuditEvent, 0, len(events))}
	for _, event := range events {
		out.Events = append(out.Events, encodeEvent(event))
	}
	return out, nil
}

func (s *Service) GetAuditEvent(ctx context.Context, in *v1.GetAuditEventRequest) (*v1.GetAuditEventResponse, error) {
	if in == nil || len(in.ProtoReflect().GetUnknown()) != 0 {
		return nil, invalid()
	}
	scope, err := s.scope(ctx, in.TenantId, in.ResourceId)
	if err != nil {
		return nil, err
	}
	event, err := s.query.Get(ctx, scope, in.EventId)
	if err != nil {
		return nil, mapError(err)
	}
	return &v1.GetAuditEventResponse{Event: encodeEvent(event)}, nil
}

func (s *Service) scope(ctx context.Context, tenant, resource string) (controller.AuditScope, error) {
	if !validID(tenant) || !validID(resource) {
		return controller.AuditScope{}, invalid()
	}
	if ctx == nil || ctx.Err() != nil {
		return controller.AuditScope{}, unavailable()
	}
	principal, err := s.auth.Authenticate(ctx)
	if ctx.Err() != nil || err != nil && principal != (inventory.Principal{}) {
		return controller.AuditScope{}, unavailable()
	}
	if errors.Is(err, inventory.ErrUnauthenticated) || err == nil && principal.ID == "" {
		return controller.AuditScope{}, kerrors.Unauthorized("UNAUTHENTICATED", "Authentication is required")
	}
	if err != nil || !validID(principal.ID) {
		return controller.AuditScope{}, unavailable()
	}
	return controller.AuditScope{TenantID: tenant, ResourceID: resource, ActorID: principal.ID}, nil
}

func validID(value string) bool {
	return value != "" && len(value) <= controller.MaxCommitIDBytes && utf8.ValidString(value) &&
		strings.TrimSpace(value) == value && !strings.ContainsFunc(value, unicode.IsControl)
}

func mapError(err error) error {
	switch {
	case errors.Is(err, controller.ErrInvalidRequest):
		return invalid()
	case errors.Is(err, controller.ErrForbidden), errors.Is(err, controller.ErrAuthorizationUnknown):
		return kerrors.Forbidden("PERMISSION_DENIED", "Access is denied")
	case errors.Is(err, controller.ErrAuditNotFound):
		return kerrors.NotFound("AUDIT_EVENT_NOT_FOUND", "Audit event was not found")
	default:
		return unavailable()
	}
}

func invalid() error { return kerrors.BadRequest("INVALID_REQUEST", "A valid audit query is required") }

func unavailable() error {
	return kerrors.ServiceUnavailable("AUDIT_UNAVAILABLE", "Audit is unavailable")
}

func encodeEvent(event domain.AuditEvent) *v1.AuditEvent {
	out := &v1.AuditEvent{
		EventId: event.ID, TenantId: event.TenantID, ResourceId: event.ResourceID, ActorId: event.ActorID,
		RequestId: event.RequestID, RequestDigest: event.RequestDigest, BaselineRevision: event.BaselineRevision,
		Revision: event.Revision, WorkId: event.WorkID, CandidateDigest: event.CandidateDigest,
		PlanHash: event.PlanHash, ArtifactDigest: event.ArtifactDigest,
	}
	switch event.Result {
	case domain.AuditCommitted:
		out.Result = v1.AuditResult_AUDIT_RESULT_COMMITTED
	case domain.AuditRejected:
		out.Result = v1.AuditResult_AUDIT_RESULT_REJECTED
	case domain.AuditUnknown:
		out.Result = v1.AuditResult_AUDIT_RESULT_UNKNOWN
	}
	switch event.Mutation {
	case domain.AuditIntent:
		out.Mutation = v1.AuditMutation_AUDIT_MUTATION_INTENT
	case domain.AuditRoleBinding:
		out.Mutation = v1.AuditMutation_AUDIT_MUTATION_ROLE_BINDING
	case domain.AuditObjectLibrary:
		out.Mutation = v1.AuditMutation_AUDIT_MUTATION_OBJECT_LIBRARY
	case domain.AuditEgressTarget:
		out.Mutation = v1.AuditMutation_AUDIT_MUTATION_EGRESS_TARGET
	}
	if a := event.Authorization; a != nil {
		out.Authorization = &v1.AuditAuthorization{AuthorityEpoch: a.AuthorityEpoch, Generation: a.Generation,
			Revision: a.Revision, StateDigest: a.StateDigest, PolicyVersion: a.PolicyVersion, PolicyDigest: a.PolicyDigest, Allowed: a.Allowed}
	}
	if f := event.Fault; f != nil {
		out.Fault = &v1.AuditFault{Code: f.Code, Field: f.Field, NodeId: f.NodeID}
	}
	return out
}

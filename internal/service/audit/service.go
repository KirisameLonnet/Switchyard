package audit

import (
	"context"
	"errors"
	"strings"
	"time"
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
	auth       inventory.Authenticator
	query      *controller.AuditQueryService
	actorNames func(context.Context, []string) (map[string]string, error)
}

func New(auth inventory.Authenticator, query *controller.AuditQueryService) (*Service, error) {
	if auth == nil || query == nil {
		return nil, controller.ErrServiceNotConfigured
	}
	return &Service{auth: auth, query: query}, nil
}

func (s *Service) WithActorNames(read func(context.Context, []string) (map[string]string, error)) *Service {
	s.actorNames = read
	return s
}

func (s *Service) attachActorNames(ctx context.Context, events []*v1.AuditEvent) {
	if s.actorNames == nil {
		return
	}
	seen := make(map[string]bool, len(events))
	ids := make([]string, 0, len(events))
	for _, event := range events {
		if strings.HasPrefix(event.ActorId, "ory:v1:") && !seen[event.ActorId] {
			ids = append(ids, event.ActorId)
			seen[event.ActorId] = true
		}
	}
	if len(ids) == 0 {
		return
	}
	names, err := s.actorNames(ctx, ids)
	if err != nil {
		return
	}
	for _, event := range events {
		event.ActorDisplayName = names[event.ActorId]
	}
}

func (s *Service) ListAuditEvents(ctx context.Context, in *v1.ListAuditEventsRequest) (*v1.ListAuditEventsResponse, error) {
	if in == nil || len(in.ProtoReflect().GetUnknown()) != 0 {
		return nil, invalid()
	}
	filters, err := auditFilters(in)
	if err != nil {
		return nil, err
	}
	scope, err := s.scope(ctx, in.TenantId, in.ResourceId, true)
	if err != nil {
		return nil, err
	}
	var events []domain.AuditEvent
	var next string
	if scope.ResourceID != "" && filters == (domain.AuditFilters{}) {
		events, next, err = s.query.List(ctx, scope, in.PageSize, in.PageToken)
	} else {
		events, next, err = s.query.Search(ctx, scope, filters, in.PageSize, in.PageToken)
	}
	if err != nil {
		return nil, mapError(err)
	}
	out := &v1.ListAuditEventsResponse{NextPageToken: next, Events: make([]*v1.AuditEvent, 0, len(events))}
	for _, event := range events {
		out.Events = append(out.Events, encodeEvent(event))
	}
	s.attachActorNames(ctx, out.Events)
	return out, nil
}

func (s *Service) GetAuditEvent(ctx context.Context, in *v1.GetAuditEventRequest) (*v1.GetAuditEventResponse, error) {
	if in == nil || len(in.ProtoReflect().GetUnknown()) != 0 {
		return nil, invalid()
	}
	scope, err := s.scope(ctx, in.TenantId, in.ResourceId, false)
	if err != nil {
		return nil, err
	}
	event, err := s.query.Get(ctx, scope, in.EventId)
	if err != nil {
		return nil, mapError(err)
	}
	encoded := encodeEvent(event)
	s.attachActorNames(ctx, []*v1.AuditEvent{encoded})
	return &v1.GetAuditEventResponse{Event: encoded}, nil
}

func (s *Service) scope(ctx context.Context, tenant, resource string, allowTenantSearch bool) (controller.AuditScope, error) {
	if !validID(tenant) || !validID(resource) && (!allowTenantSearch || resource != "") {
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

func auditFilters(in *v1.ListAuditEventsRequest) (domain.AuditFilters, error) {
	filters := domain.AuditFilters{SubjectID: in.SubjectId, NodeID: in.NodeId, PolicyResourceID: in.PolicyResourceId, ActorID: in.ActorId}
	var err error
	if in.From != "" {
		filters.From, err = time.Parse(time.RFC3339Nano, in.From)
		if err != nil || filters.From.IsZero() {
			return filters, invalid()
		}
		filters.From = filters.From.UTC()
	}
	if in.To != "" {
		filters.To, err = time.Parse(time.RFC3339Nano, in.To)
		if err != nil || filters.To.IsZero() {
			return filters, invalid()
		}
		filters.To = filters.To.UTC()
	}
	switch in.Result {
	case v1.AuditResult_AUDIT_RESULT_UNSPECIFIED:
	case v1.AuditResult_AUDIT_RESULT_COMMITTED:
		filters.Result = domain.AuditCommitted
	case v1.AuditResult_AUDIT_RESULT_REJECTED:
		filters.Result = domain.AuditRejected
	case v1.AuditResult_AUDIT_RESULT_UNKNOWN:
		filters.Result = domain.AuditUnknown
	default:
		return filters, invalid()
	}
	if !filters.Valid() {
		return filters, invalid()
	}
	return filters, nil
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
	case errors.Is(err, controller.ErrAuditCursorChanged), errors.Is(err, controller.ErrAuthorizationChanged):
		return kerrors.Conflict("AUDIT_QUERY_CHANGED", "Restart the audit query")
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
		OccurredAt: event.OccurredAt, NodeId: event.NodeID, SubjectId: event.SubjectID, PolicyResourceId: event.PolicyResourceID, Resolution: event.Resolution,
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
	case domain.AuditClientRegistration:
		out.Mutation = v1.AuditMutation_AUDIT_MUTATION_CLIENT_REGISTRATION
	case domain.AuditEgressDirective:
		out.Mutation = v1.AuditMutation_AUDIT_MUTATION_EGRESS_DIRECTIVE
	case domain.AuditConflictResolution:
		out.Mutation = v1.AuditMutation_AUDIT_MUTATION_CONFLICT_RESOLUTION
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

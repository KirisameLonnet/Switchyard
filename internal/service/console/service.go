package console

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

type Query interface {
	Tenants(context.Context, string) ([]domain.ConsoleAccess, bool, error)
	Resources(context.Context, string, string) (domain.ConsoleAccess, error)
}
type Service struct {
	v1.UnimplementedConsoleDirectoryServiceServer
	auth  inventory.Authenticator
	query Query
}

func New(auth inventory.Authenticator, query Query) (*Service, error) {
	if auth == nil || query == nil {
		return nil, controller.ErrServiceNotConfigured
	}
	return &Service{auth: auth, query: query}, nil
}
func (s *Service) ListConsoleTenants(ctx context.Context, in *v1.ListConsoleTenantsRequest) (*v1.ListConsoleTenantsResponse, error) {
	if in == nil || len(in.ProtoReflect().GetUnknown()) != 0 {
		return nil, invalid()
	}
	actor, err := s.actor(ctx)
	if err != nil {
		return nil, err
	}
	items, complete, err := s.query.Tenants(ctx, actor)
	if err != nil {
		return nil, mapError(err)
	}
	out := &v1.ListConsoleTenantsResponse{Tenants: make([]*v1.ConsoleTenant, 0, len(items)), Complete: complete}
	if named, ok := s.auth.(interface{ AuthenticatedDisplayName(context.Context) string }); ok {
		out.DisplayName = named.AuthenticatedDisplayName(ctx)
	}
	for _, item := range items {
		out.Tenants = append(out.Tenants, &v1.ConsoleTenant{TenantId: item.TenantID, AuthorizationRevision: item.AuthorizationRevision})
	}
	return out, nil
}
func (s *Service) ListConsoleResources(ctx context.Context, in *v1.ListConsoleResourcesRequest) (*v1.ListConsoleResourcesResponse, error) {
	if in == nil || len(in.ProtoReflect().GetUnknown()) != 0 || !validID(in.TenantId) {
		return nil, invalid()
	}
	actor, err := s.actor(ctx)
	if err != nil {
		return nil, err
	}
	access, err := s.query.Resources(ctx, actor, in.TenantId)
	if err != nil {
		return nil, mapError(err)
	}
	out := &v1.ListConsoleResourcesResponse{TenantId: access.TenantID, AuthorizationRevision: access.AuthorizationRevision, Resources: make([]*v1.ConsoleResource, 0, len(access.Resources))}
	for _, r := range access.Resources {
		item := &v1.ConsoleResource{ResourceId: r.ResourceID, Operations: r.Operations, Kind: r.Kind, Revision: r.Revision, Availability: r.Availability, LibraryId: r.LibraryID, EgressId: r.EgressID, Alias: r.Alias}
		if role := r.RoleSubject; role != nil {
			item.RoleSubject = &v1.RoleBindingSubject{TenantId: role.TenantID, NodeId: role.NodeID, IngressPointId: role.IngressPointID, SubjectId: role.SubjectID}
		}
		out.Resources = append(out.Resources, item)
	}
	return out, nil
}
func (s *Service) actor(ctx context.Context) (string, error) {
	if ctx == nil || ctx.Err() != nil {
		return "", mapError(controller.ErrServiceNotConfigured)
	}
	p, err := s.auth.Authenticate(ctx)
	if errors.Is(err, inventory.ErrUnauthenticated) || err == nil && p.ID == "" {
		return "", kerrors.Unauthorized("UNAUTHENTICATED", "Authentication is required")
	}
	if err != nil || !validID(p.ID) {
		return "", mapError(controller.ErrServiceNotConfigured)
	}
	return p.ID, nil
}
func validID(v string) bool {
	return v != "" && len(v) <= controller.MaxCommitIDBytes && utf8.ValidString(v) && strings.TrimSpace(v) == v && !strings.ContainsFunc(v, unicode.IsControl)
}
func invalid() error {
	return kerrors.BadRequest("INVALID_REQUEST", "A valid console directory query is required")
}
func mapError(err error) error {
	switch {
	case errors.Is(err, controller.ErrForbidden), errors.Is(err, controller.ErrAuthorizationUnknown):
		return kerrors.Forbidden("PERMISSION_DENIED", "Access is denied")
	case errors.Is(err, controller.ErrAuthorizationChanged):
		return kerrors.Conflict("DIRECTORY_CHANGED", "Authorization changed; reload the directory")
	default:
		return kerrors.ServiceUnavailable("DIRECTORY_UNAVAILABLE", "Console directory is unavailable")
	}
}

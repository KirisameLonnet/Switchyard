package egress

import (
	"context"
	"errors"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
)

type RegistrationAuthorizer interface {
	controller.Authorizer
	controller.IntentReadAuthorizer
	AuthorizeTenantManage(context.Context, string, string) (controller.CommitAuthorization, error)
	AuthorizeInventoryCatalog(context.Context, string, domain.InventoryCatalogQuery) (controller.CommitAuthorization, error)
}

type RegistrationStore interface {
	LookupEgressRegistration(context.Context, controller.AtomicIntentRead, *uint64) (domain.EgressRegistration, bool, error)
	LookupEgressRegistrationReferences(context.Context, controller.AtomicIntentRead) (domain.EgressRegistrationReferences, error)
	ListInventoryCatalog(context.Context, domain.InventoryCatalogQuery, string, domain.AuthFencePreconditions) (domain.InventoryCatalogView, error)
	ReserveEgressRegistration(context.Context, string, domain.AuthFencePreconditions, domain.CreateEgressRegistration, bool) (domain.EgressRegistration, error)
	UpdateEgressRegistration(context.Context, string, domain.AuthFencePreconditions, domain.UpdateEgressRegistration) (domain.EgressRegistration, error)
}

type RegistrationGrants interface {
	ResumeEgressRegistration(context.Context, string, domain.CreateEgressRegistration) (bool, error)
	PublishEgressRegistration(context.Context, string, domain.CreateEgressRegistration, controller.CommitAuthorization) error
}

type RegistrationService struct {
	auth       inventory.Authenticator
	authorizer RegistrationAuthorizer
	store      RegistrationStore
	grants     RegistrationGrants
}

func NewRegistrationService(auth inventory.Authenticator, authorizer RegistrationAuthorizer, store RegistrationStore, grants RegistrationGrants) (*RegistrationService, error) {
	if nilValue(auth) || nilValue(authorizer) || nilValue(store) || nilValue(grants) {
		return nil, controller.ErrServiceNotConfigured
	}
	return &RegistrationService{auth: auth, authorizer: authorizer, store: store, grants: grants}, nil
}

func (s *RegistrationService) actor(ctx context.Context) (string, error) {
	p, err := s.auth.Authenticate(ctx)
	if errors.Is(err, inventory.ErrUnauthenticated) || err == nil && p.ID == "" {
		return "", kerrors.Unauthorized("UNAUTHENTICATED", "Authentication is required")
	}
	if err != nil || !validID(p.ID) {
		return "", unavailable("AUTHENTICATION_UNAVAILABLE")
	}
	return p.ID, nil
}

func registrationFence(g controller.CommitAuthorization, actor, tenant, resource, operation string) (domain.AuthFencePreconditions, error) {
	return controller.AuthorizeFenceUse(g.Fence, g.Epoch, domain.AuthUseRequest{ActorID: actor, TenantID: tenant, ResourceID: resource, Operation: operation}, g.Decision)
}

func (s *RegistrationService) readScope(ctx context.Context, actor, tenant, resource string) (controller.AtomicIntentRead, error) {
	grant, err := s.authorizer.AuthorizeIntentRead(ctx, actor, tenant, resource)
	if err != nil {
		return controller.AtomicIntentRead{}, err
	}
	fence, err := registrationFence(grant, actor, tenant, resource, controller.IntentReadOperation)
	return controller.AtomicIntentRead{TenantID: tenant, ResourceID: resource, AuthorizationFence: fence}, err
}

func (s *RegistrationService) authorizeObservedPath(ctx context.Context, actor string, selected domain.InventoryEgressSelection, expected domain.AuthFencePreconditions) error {
	ref := selected.Interface.Scope
	query := domain.InventoryCatalogQuery{TenantID: ref.TenantID, NodeID: ref.NodeID, NamespaceID: ref.NamespaceID, Kind: domain.InventoryCatalogInterfaces}
	grant, err := s.authorizer.AuthorizeInventoryCatalog(ctx, actor, query)
	if err != nil {
		return err
	}
	fence, err := registrationFence(grant, actor, ref.TenantID, query.AuthorizationResource(), query.Operation())
	if err != nil {
		return err
	}
	if fence != expected {
		return controller.ErrAuthorizationChanged
	}
	return nil
}

func (s *RegistrationService) GetEgressRegistration(ctx context.Context, in *v1.GetEgressRegistrationRequest) (*v1.EgressRegistration, error) {
	if in == nil || !knownMessage(in.ProtoReflect()) || !validID(in.TenantId) || !domain.IsEgressTargetResourceID(in.ResourceId) || in.Revision != nil && in.GetRevision() == 0 {
		return nil, invalid()
	}
	actor, err := s.actor(ctx)
	if err != nil {
		return nil, err
	}
	return s.lookup(ctx, actor, in.TenantId, in.ResourceId, in.Revision)
}

func (s *RegistrationService) lookup(ctx context.Context, actor, tenant, resource string, revision *uint64) (*v1.EgressRegistration, error) {
	read, err := s.readScope(ctx, actor, tenant, resource)
	if err != nil {
		return nil, registrationError(err)
	}
	result, found, err := s.store.LookupEgressRegistration(ctx, read, revision)
	if err != nil {
		return nil, registrationError(err)
	}
	if !found {
		return nil, registrationError(controller.ErrIntentNotFound)
	}
	return registrationProto(result), nil
}

func (s *RegistrationService) CreateEgressRegistration(ctx context.Context, in *v1.CreateEgressRegistrationRequest) (*v1.EgressRegistration, error) {
	if in == nil || !knownMessage(in.ProtoReflect()) {
		return nil, invalid()
	}
	create := domain.CreateEgressRegistration{TenantID: in.TenantId, OperationID: in.OperationId, Name: in.Name, Selection: registrationSelection(in.TenantId, in.Selection)}
	if !create.Valid() {
		return nil, invalid()
	}
	actor, err := s.actor(ctx)
	if err != nil {
		return nil, err
	}
	if resumed, err := s.grants.ResumeEgressRegistration(ctx, actor, create); err != nil {
		return nil, registrationError(err)
	} else if resumed {
		return s.lookup(ctx, actor, create.TenantID, create.ResourceID(actor), nil)
	}
	grant, err := s.authorizer.AuthorizeTenantManage(ctx, actor, create.TenantID)
	if err != nil {
		return nil, registrationError(err)
	}
	fence, err := registrationFence(grant, actor, create.TenantID, create.TenantID, domain.AuthOperationTenantManage)
	if err != nil {
		return nil, registrationError(err)
	}
	if _, err := s.store.ReserveEgressRegistration(ctx, actor, fence, create, false); errors.Is(err, controller.ErrIntentNotFound) {
		if err := s.authorizeObservedPath(ctx, actor, create.Selection, fence); err != nil {
			return nil, registrationError(err)
		}
		if _, err := s.store.ReserveEgressRegistration(ctx, actor, fence, create, true); err != nil {
			return nil, registrationError(err)
		}
	} else if err != nil {
		return nil, registrationError(err)
	}
	if err := s.grants.PublishEgressRegistration(ctx, actor, create, grant); err != nil {
		return nil, registrationError(err)
	}
	return s.lookup(ctx, actor, create.TenantID, create.ResourceID(actor), nil)
}

func (s *RegistrationService) UpdateEgressRegistration(ctx context.Context, in *v1.UpdateEgressRegistrationRequest) (*v1.EgressRegistration, error) {
	if in == nil || !knownMessage(in.ProtoReflect()) {
		return nil, invalid()
	}
	update := domain.UpdateEgressRegistration{TenantID: in.TenantId, ResourceID: in.ResourceId, Name: in.Name, ExpectedRevision: in.ExpectedRevision, Archive: in.Archive}
	if in.Selection != nil {
		selected := registrationSelection(in.TenantId, in.Selection)
		update.Selection = &selected
	}
	if !update.Valid() {
		return nil, invalid()
	}
	actor, err := s.actor(ctx)
	if err != nil {
		return nil, err
	}
	read, err := s.readScope(ctx, actor, update.TenantID, update.ResourceID)
	if err != nil {
		return nil, registrationError(err)
	}
	grant, err := s.authorizer.AuthorizeCommit(ctx, actor, update.TenantID, update.ResourceID)
	if err != nil {
		return nil, registrationError(err)
	}
	fence, err := registrationFence(grant, actor, update.TenantID, update.ResourceID, controller.CommitIntentOperation)
	if err != nil {
		return nil, registrationError(err)
	}
	if read.AuthorizationFence != fence {
		return nil, registrationError(controller.ErrAuthorizationChanged)
	}
	if update.Selection != nil {
		if err := s.authorizeObservedPath(ctx, actor, *update.Selection, fence); err != nil {
			return nil, registrationError(err)
		}
	}
	result, err := s.store.UpdateEgressRegistration(ctx, actor, fence, update)
	if err != nil {
		return nil, registrationError(err)
	}
	return registrationProto(result), nil
}

func registrationSelection(tenant string, raw *v1.EgressRegistrationSelection) domain.InventoryEgressSelection {
	if raw == nil || raw.Interface == nil {
		return domain.InventoryEgressSelection{}
	}
	i := raw.Interface
	return domain.InventoryEgressSelection{Interface: domain.InventoryInterfaceReference{Scope: domain.InventoryObservationScope{
		NodeRecoveryScope: domain.NodeRecoveryScope{TenantID: tenant, NodeID: i.NodeId, NamespaceID: i.NamespaceId}, IngressPointID: i.IngressPointId},
		Source: domain.InventorySource{Kind: sourceKind(i.SourceKind), NativeKey: i.SourceKey}, InterfaceID: i.InterfaceId},
		ObservationSHA256: raw.ObservationSha256, ConfirmationRevision: raw.ConfirmationRevision, PathIDs: raw.PathIds}
}

func registrationProto(record domain.EgressRegistration) *v1.EgressRegistration {
	evidence, r := record.Evidence, record.Evidence.Selection.Interface
	result := &v1.EgressRegistration{TenantId: record.TenantID, ResourceId: record.ResourceID, EgressId: record.EgressID, Name: record.Name,
		Revision: record.Revision, Archived: record.Archived, ObservedAt: evidence.ObservedAt, NativeName: evidence.NativeName, NativeConfigurationId: evidence.NativeConfigurationID,
		Effect: "configuration-only-no-native-change", Selection: &v1.EgressRegistrationSelection{
			Interface: &v1.EgressTargetInterface{NodeId: r.Scope.NodeID, NamespaceId: r.Scope.NamespaceID, IngressPointId: r.Scope.IngressPointID,
				SourceKind: sourceProto(r.Source.Kind), SourceKey: r.Source.NativeKey, InterfaceId: r.InterfaceID},
			ObservationSha256: evidence.Selection.ObservationSHA256, ConfirmationRevision: evidence.Selection.ConfirmationRevision, PathIds: evidence.Selection.PathIDs}}
	for _, path := range evidence.Paths {
		result.ObservedPaths = append(result.ObservedPaths, &v1.InventoryObservedEgressPath{ObservationId: path.ObservationID(r), Family: path.Family,
			NativeDevice: path.NativeDevice, Gateway: path.Gateway, RoutingTable: path.RoutingTable, Metric: path.Metric})
	}
	return result
}

func registrationError(err error) error {
	switch {
	case errors.Is(err, grantadmin.ErrInvalid):
		return invalid()
	case errors.Is(err, domain.ErrEgressRegistrationOperation):
		return kerrors.Conflict("EGRESS_OPERATION_REUSED", "The creation request changed")
	case errors.Is(err, domain.ErrEgressRegistrationArchived):
		return kerrors.Conflict("EGRESS_ARCHIVED", "The egress registration is archived")
	case errors.Is(err, domain.ErrEgressRegistrationPublished):
		return kerrors.Conflict("EGRESS_PUBLISHED", "The published target prevents this change")
	case errors.Is(err, domain.ErrEgressRegistrationInUse):
		return kerrors.Conflict("EGRESS_IN_USE", "此出口仍被策略或设备引用")
	case errors.Is(err, grantadmin.ErrConflict):
		return mapError(controller.ErrAuthorizationChanged)
	default:
		return mapError(err)
	}
}

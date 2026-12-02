package main

import (
	"context"
	"errors"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
)

type inventoryClientRegistrar struct {
	store      *etcd.Store
	authorizer *authorizer.Authorizer
}

func (r inventoryClientRegistrar) RegisterClient(ctx context.Context, principal inventory.Principal, request domain.RegisterInventoryClient) (*v1.IngressSubject, error) {
	use := domain.AuthUseRequest{TenantID: request.Scope.TenantID, ActorID: principal.ID, ResourceID: request.Scope.NodeID, Operation: domain.AuthOperationInventoryRegisterClient}
	for range 3 {
		grant, err := r.authorizer.AuthorizeClientRegistration(ctx, principal.ID, request)
		if errors.Is(err, controller.ErrForbidden) {
			return nil, inventory.ErrSubjectForbidden
		}
		if err != nil {
			return nil, inventory.ErrSubjectAuthorizationUnavailable
		}
		fence, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, use, grant.Decision)
		if err != nil {
			return nil, inventory.ErrSubjectAuthorizationUnavailable
		}
		record, err := r.store.RegisterObservedClient(ctx, request, principal.ID, fence, controller.AllowedAuditAuthorization(grant, use))
		switch {
		case errors.Is(err, controller.ErrAuthorizationChanged):
			continue
		case errors.Is(err, controller.ErrAuthorizationUnknown):
			return nil, inventory.ErrSubjectAuthorizationUnavailable
		case errors.Is(err, etcd.ErrIngressSubjectConflict), errors.Is(err, domain.ErrInventorySequence), errors.Is(err, domain.ErrInventoryObservation):
			return nil, inventory.ErrClientRegistrationChanged
		case err != nil:
			return nil, err
		}
		return &v1.IngressSubject{
			TenantId: record.TenantID, NodeId: record.NodeID, IngressPointId: record.IngressPointID,
			SubjectId: record.SubjectID, Alias: record.Alias, RegisteredClient: true, ManagementState: v1.ManagementState_MANAGEMENT_STATE_UNMANAGED,
		}, nil
	}
	return nil, inventory.ErrSubjectAuthorizationUnavailable
}

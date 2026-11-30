package main

import (
	"context"
	"errors"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
)

type inventoryInterfaceConfirmer struct {
	store      *etcd.Store
	authorizer *authorizer.Authorizer
}

func (q inventoryInterfaceConfirmer) ConfirmInterface(ctx context.Context, p inventory.Principal, request domain.InventoryConfirmationRequest) (domain.InventoryInterfaceConfirmation, error) {
	var empty domain.InventoryInterfaceConfirmation
	use := domain.AuthUseRequest{TenantID: request.Reference.Scope.TenantID, ActorID: p.ID, ResourceID: request.Reference.Scope.NodeID, Operation: domain.AuthOperationInventoryConfirm}
	for range 3 {
		grant, err := q.authorizer.AuthorizeInterfaceConfirmation(ctx, p.ID, request.Reference)
		if errors.Is(err, controller.ErrForbidden) {
			return empty, inventory.ErrSubjectForbidden
		}
		if err != nil {
			return empty, inventory.ErrSubjectAuthorizationUnavailable
		}
		fence, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, use, grant.Decision)
		if err != nil {
			return empty, inventory.ErrSubjectAuthorizationUnavailable
		}
		record, err := q.store.ConfirmAuthorizedInventoryInterface(ctx, request, p.ID, fence)
		if errors.Is(err, controller.ErrAuthorizationChanged) {
			continue
		}
		if errors.Is(err, controller.ErrAuthorizationUnknown) {
			return empty, inventory.ErrSubjectAuthorizationUnavailable
		}
		if errors.Is(err, etcd.ErrInventoryConfirmationConflict) || errors.Is(err, domain.ErrInventoryConfirmation) || errors.Is(err, controller.ErrInvalidRequest) {
			return empty, inventory.ErrConfirmationChanged
		}
		return record, err
	}
	return empty, inventory.ErrSubjectAuthorizationUnavailable
}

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

type inventoryObservationQuery struct {
	store      *etcd.Store
	authorizer *authorizer.Authorizer
}

func (q inventoryObservationQuery) ReadInventoryObservation(ctx context.Context, principal inventory.Principal,
	scope domain.InventoryObservationScope, source domain.InventorySource,
) (domain.InventoryObservationView, error) {
	unknown := domain.InventoryObservationView{Freshness: domain.InventoryUnknown}
	use := domain.AuthUseRequest{TenantID: scope.TenantID, ActorID: principal.ID, ResourceID: scope.NodeID, Operation: domain.AuthOperationInventoryObservationRead}
	for range 3 {
		grant, err := q.authorizer.AuthorizeInventoryObservationRead(ctx, principal.ID, scope.TenantID, scope.NodeID)
		if errors.Is(err, controller.ErrForbidden) {
			return unknown, inventory.ErrSubjectForbidden
		}
		if err != nil {
			return unknown, inventory.ErrSubjectAuthorizationUnavailable
		}
		fence, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, use, grant.Decision)
		if err != nil {
			return unknown, inventory.ErrSubjectAuthorizationUnavailable
		}
		view, err := q.store.LookupAuthorizedInventoryObservation(ctx, scope, source, principal.ID, fence)
		if errors.Is(err, controller.ErrAuthorizationChanged) {
			continue
		}
		if errors.Is(err, controller.ErrAuthorizationUnknown) {
			return unknown, inventory.ErrSubjectAuthorizationUnavailable
		}
		return view, err
	}
	return unknown, inventory.ErrSubjectAuthorizationUnavailable
}

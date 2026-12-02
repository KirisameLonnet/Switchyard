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

type inventoryCatalogQuery struct {
	store      *etcd.Store
	authorizer *authorizer.Authorizer
}

func (q inventoryCatalogQuery) ReadCatalog(ctx context.Context, principal inventory.Principal, query domain.InventoryCatalogQuery) (domain.InventoryCatalogView, error) {
	var empty domain.InventoryCatalogView
	use := domain.AuthUseRequest{TenantID: query.TenantID, ActorID: principal.ID, ResourceID: query.AuthorizationResource(), Operation: query.Operation()}
	for range 3 {
		grant, err := q.authorizer.AuthorizeInventoryCatalog(ctx, principal.ID, query)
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
		var view domain.InventoryCatalogView
		if query.Kind == domain.InventoryCatalogEgresses {
			access, accessErr := q.authorizer.ConsoleAccess(ctx, principal.ID, query.TenantID)
			if errors.Is(accessErr, controller.ErrForbidden) || accessErr == nil && access.AuthorizationRevision != grant.Fence.Fence.Snapshot.PGRevision {
				continue
			}
			if accessErr != nil {
				return empty, inventory.ErrSubjectAuthorizationUnavailable
			}
			view, err = q.store.ListEgressCatalogWithRegistrations(ctx, query, principal.ID, fence, access)
		} else {
			view, err = q.store.ListInventoryCatalog(ctx, query, principal.ID, fence)
		}
		if errors.Is(err, controller.ErrAuthorizationChanged) {
			continue
		}
		if errors.Is(err, controller.ErrAuthorizationUnknown) {
			return empty, inventory.ErrSubjectAuthorizationUnavailable
		}
		return view, err
	}
	return empty, inventory.ErrSubjectAuthorizationUnavailable
}

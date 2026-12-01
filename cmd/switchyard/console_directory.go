package main

import (
	"context"
	"errors"
	"slices"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/adapters/postgres"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type consoleDirectoryQuery struct {
	store      *etcd.Store
	ledger     *postgres.GrantLedger
	authorizer *authorizer.Authorizer
	intents    *controller.CurrentIntentService
}

func (q consoleDirectoryQuery) Tenants(ctx context.Context, actor string) ([]domain.ConsoleAccess, bool, error) {
	if err := q.store.CheckIdentityWriter(ctx); err != nil {
		return nil, false, err
	}
	candidates, err := q.ledger.ListConsoleTenantCandidates(ctx)
	if err != nil {
		return nil, false, err
	}
	items, complete := []domain.ConsoleAccess{}, true
	for _, tenant := range candidates {
		access, err := q.authorizer.ConsoleAccess(ctx, actor, tenant)
		if errors.Is(err, controller.ErrForbidden) {
			continue
		}
		if err != nil {
			complete = false
			continue
		}
		access.Resources = nil
		items = append(items, access)
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	return items, complete, nil
}

func (q consoleDirectoryQuery) Resources(ctx context.Context, actor, tenant string) (domain.ConsoleAccess, error) {
	if err := q.store.CheckIdentityWriter(ctx); err != nil {
		return domain.ConsoleAccess{}, err
	}
	access, err := q.authorizer.ConsoleAccess(ctx, actor, tenant)
	if err != nil {
		return domain.ConsoleAccess{}, err
	}
	for index := range access.Resources {
		item := &access.Resources[index]
		item.Availability = "point-read"
		switch {
		case domain.IsRoleBindingResourceID(item.ResourceID):
			item.Kind = "role-binding"
		case domain.IsObjectLibraryResourceID(item.ResourceID):
			item.Kind = "object-library"
		case domain.IsEgressTargetResourceID(item.ResourceID):
			item.Kind = "egress-target"
		case slices.Contains(item.Operations, domain.AuthOperationIntentRead):
			item.Kind = "policy"
			current, err := q.intents.Get(ctx, controller.CurrentIntentRequest{ActorID: actor, TenantID: tenant, ResourceID: item.ResourceID})
			if errors.Is(err, controller.ErrForbidden) || errors.Is(err, controller.ErrAuthorizationChanged) || errors.Is(err, controller.ErrAuthorizationUnknown) {
				return domain.ConsoleAccess{}, err
			}
			if err != nil && !errors.Is(err, controller.ErrIntentNotFound) {
				item.Availability = "unavailable"
				continue
			}
			revision := current.Revision
			item.Revision = &revision
			item.Availability = "ready"
			if revision == 0 {
				item.Availability = "unpublished"
			}
		case slices.Contains(item.Operations, domain.AuthOperationInventorySubjectList) || slices.Contains(item.Operations, domain.AuthOperationInventoryInterfaceList):
			item.Kind = "node"
		case item.ResourceID == tenant:
			item.Kind = "scope"
		default:
			item.Kind = "other"
		}
	}
	// A concurrent revocation must not return a mixture of old discovery and
	// newly read policies under a different authorization revision.
	latest, err := q.authorizer.ConsoleAccess(ctx, actor, tenant)
	if err != nil {
		return domain.ConsoleAccess{}, err
	}
	if latest.AuthorizationRevision != access.AuthorizationRevision {
		return domain.ConsoleAccess{}, controller.ErrAuthorizationChanged
	}
	return access, nil
}

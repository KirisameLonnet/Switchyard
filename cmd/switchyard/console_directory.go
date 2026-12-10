package main

import (
	"context"
	"errors"
	"slices"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/adapters/postgres"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
)

type consoleDirectoryQuery struct {
	store      *etcd.Store
	ledger     *postgres.GrantLedger
	authorizer *authorizer.Authorizer
	intents    *controller.CurrentIntentService
	commits    *controller.CommitService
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
		case domain.IsEnrolledPolicyTargetResourceID(item.ResourceID):
			item.Kind, item.Alias = "device-deployment", "设备策略"
		case domain.IsObjectLibraryResourceID(item.ResourceID):
			item.Kind = "object-library"
			if !slices.Contains(item.Operations, domain.AuthOperationIntentRead) {
				continue
			}
			sources, err := q.commits.GetObjectLibrarySources(ctx, controller.CurrentIntentRequest{ActorID: actor, TenantID: tenant, ResourceID: item.ResourceID})
			if errors.Is(err, controller.ErrForbidden) || errors.Is(err, controller.ErrAuthorizationChanged) || errors.Is(err, controller.ErrAuthorizationUnknown) {
				return domain.ConsoleAccess{}, err
			}
			if err != nil {
				item.Availability = "unavailable"
				continue
			}
			item.LibraryID = sources.LibraryID
			if metadata, found, err := q.objectLibraryMetadata(ctx, actor, tenant, item.ResourceID); err == nil && found {
				item.Alias = metadata.Name
				if metadata.Archived {
					item.Availability = "archived"
					continue
				}
			} else if errors.Is(err, controller.ErrForbidden) || errors.Is(err, controller.ErrAuthorizationChanged) || errors.Is(err, controller.ErrAuthorizationUnknown) {
				return domain.ConsoleAccess{}, err
			}
			current, err := q.commits.GetObjectLibrary(ctx, controller.ObjectLibraryReadRequest{ActorID: actor, TenantID: tenant, LibraryID: sources.LibraryID})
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
		case domain.IsEgressTargetResourceID(item.ResourceID):
			item.Kind = "egress-target"
			if !slices.Contains(item.Operations, domain.AuthOperationIntentRead) {
				continue
			}
			scope, err := q.resourceReadScope(ctx, actor, tenant, item.ResourceID)
			if err != nil {
				return domain.ConsoleAccess{}, err
			}
			registration, found, err := q.store.LookupEgressRegistration(ctx, scope, nil)
			if err != nil {
				return domain.ConsoleAccess{}, err
			}
			if found {
				item.EgressID, item.Alias, item.Revision = registration.EgressID, registration.Name, &registration.Revision
				item.Availability = "registered"
				if registration.Archived {
					item.Availability = "archived"
				}
				continue
			}
			current, err := q.intents.Get(ctx, controller.CurrentIntentRequest{ActorID: actor, TenantID: tenant, ResourceID: item.ResourceID})
			if errors.Is(err, controller.ErrForbidden) || errors.Is(err, controller.ErrAuthorizationChanged) || errors.Is(err, controller.ErrAuthorizationUnknown) {
				return domain.ConsoleAccess{}, err
			}
			if err != nil {
				item.Availability = "unavailable"
				continue
			}
			target, err := compiler.ParseEgressTargetIntent(tenant, current.Content)
			if err != nil || domain.EgressTargetResourceID(tenant, target.EgressID) != item.ResourceID {
				item.Availability = "unavailable"
				continue
			}
			item.EgressID, item.Alias, item.Revision, item.Availability = target.EgressID, target.Alias, &current.Revision, "ready"
		case slices.Contains(item.Operations, domain.AuthOperationIntentRead):
			item.Kind = "policy"
			packageRecord, found, err := q.policyPackage(ctx, actor, tenant, item.ResourceID)
			if err != nil {
				return domain.ConsoleAccess{}, err
			}
			if found && packageRecord.Name != "" {
				item.Alias = packageRecord.Name
			}
			if found && packageRecord.Archived {
				item.Revision, item.Availability = &packageRecord.PublishedRevision, "archived"
				continue
			}
			if found && packageRecord.PublishedRevision == 0 {
				zero := uint64(0)
				item.Revision, item.Availability = &zero, "unpublished"
				continue
			}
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
		case slices.Contains(item.Operations, domain.AuthOperationInventorySubjectList) || slices.Contains(item.Operations, domain.AuthOperationInventoryInterfaceList) || slices.Contains(item.Operations, domain.AuthOperationInventoryClientList):
			item.Kind = "node"
		case item.ResourceID == tenant:
			item.Kind = "scope"
		default:
			item.Kind = "other"
		}
	}
	// A concurrent revocation must not return a mixture of old discovery and
	// newly read policies under a different authorization revision.
	q.roleNames(ctx, actor, tenant, access.Resources)
	q.inventoryResourceNames(ctx, actor, tenant, access.Resources)
	latest, err := q.authorizer.ConsoleAccess(ctx, actor, tenant)
	if err != nil {
		return domain.ConsoleAccess{}, err
	}
	if latest.AuthorizationRevision != access.AuthorizationRevision {
		return domain.ConsoleAccess{}, controller.ErrAuthorizationChanged
	}
	return access, nil
}

func (q consoleDirectoryQuery) inventoryResourceNames(ctx context.Context, actor, tenant string, resources []domain.ConsoleResourceAccess) {
	nodes := map[string]*domain.ConsoleResourceAccess{}
	deployments := map[string]*domain.ConsoleResourceAccess{}
	for i := range resources {
		switch resources[i].Kind {
		case "node":
			if resources[i].Alias == "" {
				nodes[resources[i].ResourceID] = &resources[i]
			}
		case "device-deployment":
			deployments[resources[i].ResourceID] = &resources[i]
		}
	}
	if len(nodes) == 0 && len(deployments) == 0 {
		return
	}
	catalog := inventoryCatalogQuery{store: q.store, authorizer: q.authorizer}
	view, err := catalog.ReadCatalog(ctx, inventory.Principal{ID: actor}, domain.InventoryCatalogQuery{Kind: domain.InventoryCatalogNodes, TenantID: tenant})
	if err != nil {
		return
	}
	for scope, details := range view.NodeDetails {
		if details.Alias == "" {
			continue
		}
		if item := nodes[scope.NodeID]; item != nil {
			item.Alias = details.Alias
		}
		if item := deployments[domain.EnrolledPolicyTargetResourceID(scope)]; item != nil {
			item.Alias = details.Alias + " · 设备策略"
		}
	}
}

func (q consoleDirectoryQuery) policyPackage(ctx context.Context, actor, tenant, resource string) (domain.PolicyPackageRecord, bool, error) {
	scope, err := q.resourceReadScope(ctx, actor, tenant, resource)
	if err != nil {
		return domain.PolicyPackageRecord{}, false, err
	}
	return q.store.LookupPolicyPackage(ctx, scope)
}

func (q consoleDirectoryQuery) resourceReadScope(ctx context.Context, actor, tenant, resource string) (controller.AtomicIntentRead, error) {
	grant, err := q.authorizer.AuthorizeIntentRead(ctx, actor, tenant, resource)
	if err != nil {
		return controller.AtomicIntentRead{}, err
	}
	fence, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, domain.AuthUseRequest{
		TenantID: tenant, ResourceID: resource, ActorID: actor, Operation: controller.IntentReadOperation,
	}, grant.Decision)
	if err != nil {
		return controller.AtomicIntentRead{}, controller.ErrAuthorizationUnknown
	}
	return controller.AtomicIntentRead{TenantID: tenant, ResourceID: resource, AuthorizationFence: fence}, nil
}

// Resolve display names through the existing node-scoped inventory permission,
// once per authorized node, rather than making the browser join every row.
func (q consoleDirectoryQuery) roleNames(ctx context.Context, actor, tenant string, resources []domain.ConsoleResourceAccess) {
	roles := map[string]*domain.ConsoleResourceAccess{}
	for index := range resources {
		if resources[index].Kind == "role-binding" {
			roles[resources[index].ResourceID] = &resources[index]
		}
	}
	if len(roles) == 0 {
		return
	}
	catalog := inventoryCatalogQuery{store: q.store, authorizer: q.authorizer}
	for _, resource := range resources {
		if !slices.Contains(resource.Operations, domain.AuthOperationInventorySubjectList) {
			continue
		}
		view, err := catalog.ReadCatalog(ctx, inventory.Principal{ID: actor}, domain.InventoryCatalogQuery{Kind: domain.InventoryCatalogSubjects, TenantID: tenant, NodeID: resource.ResourceID})
		if err != nil {
			continue // Missing name metadata is not evidence of a missing Work.
		}
		for _, subject := range view.Subjects {
			ref := domain.RoleBindingSubject{TenantID: subject.TenantID, NodeID: subject.NodeID, IngressPointID: subject.IngressPointID, SubjectID: subject.SubjectID}
			if item := roles[domain.RoleBindingResourceID(ref)]; item != nil {
				item.RoleSubject = &ref
				if subject.Alias != nil {
					item.Alias = *subject.Alias
				}
			}
		}
	}
}

// DeploymentScope resolves one enrolled deployment resource to its node and
// namespace from the recorded enrollment. The console never derives a scope
// from an opaque identifier.
func (q consoleDirectoryQuery) DeploymentScope(ctx context.Context, tenant, resource string) (domain.NodeRecoveryScope, bool) {
	return q.store.DeploymentScope(ctx, tenant, resource)
}

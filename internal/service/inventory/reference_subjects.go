package inventory

import (
	"context"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type ReferenceCatalogAuthorizer interface {
	AuthorizeInventoryCatalog(context.Context, string, domain.InventoryCatalogQuery) (controller.CommitAuthorization, error)
}

type ReferenceCatalogStore interface {
	ListInventoryCatalog(context.Context, domain.InventoryCatalogQuery, string, domain.AuthFencePreconditions) (domain.InventoryCatalogView, error)
}

// ReferenceSubjectNames resolves only subjects the caller can read under the
// same authorization generation as the resource that led to the lookup.
func ReferenceSubjectNames(ctx context.Context, auth ReferenceCatalogAuthorizer, store ReferenceCatalogStore,
	actor string, fence domain.AuthFencePreconditions, tenant, node string,
) (map[domain.RoleBindingSubject]string, error) {
	query := domain.InventoryCatalogQuery{Kind: domain.InventoryCatalogSubjects, TenantID: tenant, NodeID: node}
	grant, err := auth.AuthorizeInventoryCatalog(ctx, actor, query)
	if err != nil {
		return nil, err
	}
	actual, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, domain.AuthUseRequest{
		ActorID: actor, TenantID: tenant, ResourceID: query.AuthorizationResource(), Operation: query.Operation(),
	}, grant.Decision)
	if err != nil {
		return nil, err
	}
	if actual != fence {
		return nil, controller.ErrAuthorizationChanged
	}
	catalog, err := store.ListInventoryCatalog(ctx, query, actor, fence)
	if err != nil {
		return nil, err
	}
	visible := make(map[domain.RoleBindingSubject]string, len(catalog.Subjects))
	for _, row := range catalog.Subjects {
		subject := domain.RoleBindingSubject{TenantID: row.TenantID, NodeID: row.NodeID, IngressPointID: row.IngressPointID, SubjectID: row.SubjectID}
		if row.TenantID != tenant || row.NodeID != node || !subject.Valid() {
			return nil, controller.ErrOutcomeUnknown
		}
		name := row.ObservedName
		if row.Alias != nil && *row.Alias != "" {
			name = *row.Alias
		}
		if name == "" && len(row.ObservedAddresses) != 0 {
			name = row.ObservedAddresses[0]
		}
		visible[subject] = name
	}
	return visible, nil
}

package authorizer

import (
	"context"
	"sort"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// ConsoleAccess discovers the caller's own exact grants from the same verified
// snapshot used by all operation checks. Every call rereads the current fence;
// neither a cached directory nor a visible menu grants subsequent access.
func (a *Authorizer) ConsoleAccess(ctx context.Context, actor, tenant string) (domain.ConsoleAccess, error) {
	if actor == "" || tenant == "" {
		return domain.ConsoleAccess{}, controller.ErrInvalidRequest
	}
	e, err := a.entry(ctx, tenant)
	if err != nil {
		return domain.ConsoleAccess{}, err
	}
	resources := map[string]map[string]bool{}
	add := func(resource, operation string) {
		if resources[resource] == nil {
			resources[resource] = map[string]bool{}
		}
		resources[resource][operation] = true
	}
	for _, grant := range e.readGrants {
		if grant.Actor == actor {
			add(grant.Resource, grant.Operation)
		}
	}
	for _, grant := range e.commitGrants {
		if grant.Actor == actor {
			add(grant.Resource, grant.Operation)
		}
	}
	if len(resources) == 0 {
		return domain.ConsoleAccess{}, controller.ErrForbidden
	}
	out := domain.ConsoleAccess{TenantID: tenant, AuthorizationRevision: e.fence.Fence.Snapshot.PGRevision,
		Resources: make([]domain.ConsoleResourceAccess, 0, len(resources))}
	for resource, operations := range resources {
		item := domain.ConsoleResourceAccess{ResourceID: resource, Operations: make([]string, 0, len(operations))}
		for operation := range operations {
			item.Operations = append(item.Operations, operation)
		}
		sort.Strings(item.Operations)
		out.Resources = append(out.Resources, item)
	}
	sort.Slice(out.Resources, func(i, j int) bool { return out.Resources[i].ResourceID < out.Resources[j].ResourceID })
	return out, nil
}

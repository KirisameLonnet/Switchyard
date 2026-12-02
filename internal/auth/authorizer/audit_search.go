package authorizer

import (
	"context"
	"sort"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// AuthorizeAuditResources enumerates the verified exact list grants from one
// active snapshot. Tenant membership alone does not authorize a resource.
func (a *Authorizer) AuthorizeAuditResources(ctx context.Context, actor, tenant string) ([]string, domain.AuthFencePreconditions, error) {
	if actor == "" || tenant == "" {
		return nil, domain.AuthFencePreconditions{}, controller.ErrInvalidRequest
	}
	entry, err := a.entry(ctx, tenant)
	if err != nil {
		return nil, domain.AuthFencePreconditions{}, err
	}
	var resources []string
	for _, grant := range entry.readGrants {
		if grant.Actor == actor && grant.Operation == domain.AuthOperationAuditList {
			resources = append(resources, grant.Resource)
		}
	}
	if len(resources) == 0 {
		return nil, domain.AuthFencePreconditions{}, controller.ErrForbidden
	}
	sort.Strings(resources)
	fence, err := controller.CheckActiveAuthFence(entry.fence, entry.epoch)
	if err != nil {
		return nil, domain.AuthFencePreconditions{}, controller.ErrAuthorizationUnknown
	}
	return resources, fence, nil
}

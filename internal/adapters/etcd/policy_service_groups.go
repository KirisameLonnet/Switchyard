package etcd

import (
	"context"
	"errors"
	"reflect"

	clientv3 "go.etcd.io/etcd/client/v3"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// Bound the number of immutable history comparisons in a single policy
// write, independently from the number of rules using those versions.
const maxPolicyServiceLibraryVersions = 32

func (s *Store) pinPolicyServiceGroups(ctx context.Context, request controller.AtomicCommit) ([]clientv3.Cmp, error) {
	groups, err := compiler.PolicyServiceGroupUses(request.TenantID, request.Content)
	if err != nil {
		return nil, domain.ErrPolicyPackageInvalid
	}
	if len(groups) == 0 {
		return nil, nil
	}
	authorize, err := authorizer.New(s)
	if err != nil {
		return nil, controller.ErrAuthorizationUnknown
	}
	libraries := map[domain.ObjectLibraryReference]map[string]domain.LibraryServiceGroup{}
	authorized := map[string]bool{}
	var conditions []clientv3.Cmp
	for _, group := range groups {
		reference := group.Reference()
		if libraries[reference] == nil {
			if len(libraries) == maxPolicyServiceLibraryVersions {
				return nil, domain.ErrPolicyPackageInvalid
			}
			resource := domain.ObjectLibraryResourceID(reference.TenantID, reference.LibraryID)
			if !authorized[resource] {
				if err := useDevicePolicyGrant(ctx, authorize.AuthorizeIntentRead, request, resource, domain.AuthOperationIntentRead); err != nil {
					return nil, err
				}
				authorized[resource] = true
			}
			scope := request
			scope.ResourceID = resource
			scope.PolicyReadFence = request.AuthorizationFence
			frozen, guards, err := s.readBindingPolicy(ctx, scope, domain.RoleBindingPolicy{
				TenantID: reference.TenantID, ResourceID: resource, Revision: reference.Revision, Digest: reference.Digest,
			})
			if errors.Is(err, controller.ErrPlanRejected) || errors.Is(err, controller.ErrIntentNotFound) {
				return nil, domain.ErrPolicyPackageInvalid
			}
			if err != nil {
				return nil, err
			}
			library, err := compiler.ParseObjectLibraryIntent(reference.TenantID, frozen.Content)
			if err != nil || library.LibraryID != reference.LibraryID {
				return nil, controller.ErrOutcomeUnknown
			}
			libraryGroups := make(map[string]domain.LibraryServiceGroup, len(library.ServiceGroups))
			for _, value := range library.ServiceGroups {
				libraryGroups[value.ID] = value
			}
			libraries[reference] = libraryGroups

			// The read verified the complete atomic publication. Bind the
			// specific immutable version to the policy write; the policy's
			// transaction already compares the shared tenant auth fence.
			versionKey := keysFor(s.root, scope, reference.Revision, "").version
			found := false
			for _, guard := range guards {
				if string(guard.KeyBytes()) == versionKey {
					conditions = append(conditions, guard)
					found = true
					break
				}
			}
			if !found {
				return nil, controller.ErrOutcomeUnknown
			}
		}
		if !reflect.DeepEqual(libraries[reference][group.Definition.ID], group.Definition) {
			return nil, domain.ErrPolicyPackageInvalid
		}
	}
	return conditions, nil
}

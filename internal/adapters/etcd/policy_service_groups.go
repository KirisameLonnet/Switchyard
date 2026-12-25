package etcd

import (
	"context"
	"errors"
	"reflect"
	"slices"

	clientv3 "go.etcd.io/etcd/client/v3"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// Bound the number of immutable history comparisons in a single policy
// write, independently from the number of rules using those versions.
const maxPolicyGroupLibraryVersions = 32

func (s *Store) pinPolicyLibraryGroups(ctx context.Context, request controller.AtomicCommit) ([]clientv3.Cmp, error) {
	groups, err := compiler.PolicyServiceGroupUses(request.TenantID, request.Content)
	if err != nil {
		return nil, domain.ErrPolicyPackageInvalid
	}
	egresses, err := compiler.PolicyEgressGroupUses(request.TenantID, request.Content)
	if err != nil {
		return nil, domain.ErrPolicyPackageInvalid
	}
	addresses, err := compiler.PolicyAddressGroupUses(request.TenantID, request.Content)
	if err != nil {
		return nil, domain.ErrPolicyPackageInvalid
	}
	if len(groups)+len(egresses)+len(addresses) == 0 {
		return nil, nil
	}
	authorize, err := authorizer.New(s)
	if err != nil {
		return nil, controller.ErrAuthorizationUnknown
	}
	libraries := map[domain.ObjectLibraryReference]domain.ObjectLibraryIntent{}
	authorized := map[string]bool{}
	var conditions []clientv3.Cmp
	readLibrary := func(reference domain.ObjectLibraryReference) (domain.ObjectLibraryIntent, error) {
		var empty domain.ObjectLibraryIntent
		if library, found := libraries[reference]; found {
			return library, nil
		}
		if len(libraries) == maxPolicyGroupLibraryVersions {
			return empty, domain.ErrPolicyPackageInvalid
		}
		resource := domain.ObjectLibraryResourceID(reference.TenantID, reference.LibraryID)
		if !authorized[resource] {
			if err := useDevicePolicyGrant(ctx, authorize.AuthorizeIntentRead, request, resource, domain.AuthOperationIntentRead); err != nil {
				return empty, err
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
			return empty, domain.ErrPolicyPackageInvalid
		}
		if err != nil {
			return empty, err
		}
		library, err := compiler.ParseObjectLibraryIntent(reference.TenantID, frozen.Content)
		if err != nil || library.LibraryID != reference.LibraryID {
			return empty, controller.ErrOutcomeUnknown
		}
		// The scoped read verified the complete history. Pin its immutable
		// version in the policy write alongside the shared auth fence.
		versionKey := keysFor(s.root, scope, reference.Revision, "").version
		for _, guard := range guards {
			if string(guard.KeyBytes()) == versionKey {
				conditions = append(conditions, guard)
				libraries[reference] = library
				return library, nil
			}
		}
		return empty, controller.ErrOutcomeUnknown
	}
	for _, group := range groups {
		library, err := readLibrary(group.Reference())
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(library.ServiceGroups, func(row domain.LibraryServiceGroup) bool { return reflect.DeepEqual(row, group.Definition) }) {
			return nil, domain.ErrPolicyPackageInvalid
		}
	}
	for _, use := range egresses {
		library, err := readLibrary(use.Group.Reference())
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(library.EgressGroups, func(row domain.LibraryEgressGroup) bool {
			return row.ID == use.Group.GroupID && slices.Equal(row.EgressIDs, use.EgressIDs)
		}) {
			return nil, domain.ErrPolicyPackageInvalid
		}
	}
	for _, use := range addresses {
		library, err := readLibrary(use.Library)
		if err != nil {
			return nil, err
		}
		if !matchesLibraryAddressGroup(library, use) {
			return nil, domain.ErrPolicyPackageInvalid
		}
	}
	return conditions, nil
}

// matchesLibraryAddressGroup compares members as a set keyed by member ID.
func matchesLibraryAddressGroup(library domain.ObjectLibraryIntent, use compiler.PolicyAddressGroupUse) bool {
	index := slices.IndexFunc(library.AddressGroups, func(row domain.LibraryAddressGroup) bool { return row.ID == use.Group.ID })
	if index < 0 || len(library.AddressGroups[index].Members) != len(use.Group.Members) {
		return false
	}
	pinned := make(map[string]domain.LibraryAddressMember, len(use.Group.Members))
	for _, member := range library.AddressGroups[index].Members {
		pinned[member.ID] = member
	}
	for _, member := range use.Group.Members {
		row, found := pinned[member.ID]
		if !found {
			return false
		}
		delete(pinned, member.ID)
		if member.Group == nil {
			if row.Prefix == nil || *row.Prefix != member.Prefix {
				return false
			}
		} else if row.GroupID == nil || *row.GroupID != member.Group.GroupID {
			return false
		}
	}
	for _, id := range use.UnlinkedNested {
		if !slices.ContainsFunc(library.RuleSources, func(row domain.LibraryRuleSource) bool { return row.GroupID == id }) {
			return false
		}
	}
	return true
}

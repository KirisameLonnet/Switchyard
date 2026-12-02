package egress

import (
	"context"
	"errors"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
)

func (s *RegistrationService) GetEgressReferences(ctx context.Context, in *v1.GetEgressReferencesRequest) (*v1.EgressReferences, error) {
	if in == nil || !knownMessage(in.ProtoReflect()) || !validID(in.TenantId) || !domain.IsEgressTargetResourceID(in.ResourceId) {
		return nil, invalid()
	}
	actor, err := s.actor(ctx)
	if err != nil {
		return nil, err
	}
	scope, err := s.readScope(ctx, actor, in.TenantId, in.ResourceId)
	if err != nil {
		return nil, registrationError(err)
	}
	refs, err := s.store.LookupEgressRegistrationReferences(ctx, scope)
	if err != nil {
		return nil, registrationError(err)
	}
	result := &v1.EgressReferences{TenantId: scope.TenantID, ResourceId: scope.ResourceID, Revision: refs.Revision, InUse: refs.InUse()}
	for _, ref := range refs.Policies {
		policy, err := s.readScope(ctx, actor, scope.TenantID, ref.ResourceID)
		if errors.Is(err, controller.ErrForbidden) {
			result.HasHiddenReferences = true
			continue
		}
		if err != nil {
			return nil, registrationError(err)
		}
		if policy.AuthorizationFence != scope.AuthorizationFence {
			return nil, registrationError(controller.ErrAuthorizationChanged)
		}
		result.Policies = append(result.Policies, &v1.EgressPolicyReference{ResourceId: ref.ResourceID, Name: ref.Name,
			DraftRevision: ref.DraftRevision, PublishedRevision: ref.PublishedRevision})
	}
	visible := map[string]map[domain.RoleBindingSubject]string{}
	for _, ref := range refs.Devices {
		names, found := visible[ref.Scope.NodeID]
		if !found {
			names, err = inventory.ReferenceSubjectNames(ctx, s.authorizer, s.store, actor, scope.AuthorizationFence, ref.Scope.TenantID, ref.Scope.NodeID)
			if err != nil && !errors.Is(err, controller.ErrForbidden) {
				return nil, registrationError(err)
			}
			visible[ref.Scope.NodeID] = names
		}
		name, canRead := names[ref.Subject]
		if !canRead {
			result.HasHiddenReferences = true
			continue
		}
		result.Devices = append(result.Devices, &v1.EgressDeviceReference{NodeId: ref.Scope.NodeID, NamespaceId: ref.Scope.NamespaceID,
			IngressPointId: ref.Subject.IngressPointID, SubjectId: ref.Subject.SubjectID, Name: name})
	}
	return result, nil
}

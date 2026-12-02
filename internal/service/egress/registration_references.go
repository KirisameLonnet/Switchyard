package egress

import (
	"context"
	"errors"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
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
			names, err = s.egressReferenceSubjects(ctx, actor, scope.AuthorizationFence, ref.Scope)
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

func (s *RegistrationService) egressReferenceSubjects(ctx context.Context, actor string, fence domain.AuthFencePreconditions,
	scope domain.NodeRecoveryScope,
) (map[domain.RoleBindingSubject]string, error) {
	query := domain.InventoryCatalogQuery{Kind: domain.InventoryCatalogSubjects, TenantID: scope.TenantID, NodeID: scope.NodeID}
	grant, err := s.authorizer.AuthorizeInventoryCatalog(ctx, actor, query)
	if err != nil {
		return nil, err
	}
	actual, err := registrationFence(grant, actor, scope.TenantID, query.AuthorizationResource(), query.Operation())
	if err != nil {
		return nil, err
	}
	if actual != fence {
		return nil, controller.ErrAuthorizationChanged
	}
	catalog, err := s.store.ListInventoryCatalog(ctx, query, actor, fence)
	if err != nil {
		return nil, err
	}
	visible := make(map[domain.RoleBindingSubject]string, len(catalog.Subjects))
	for _, row := range catalog.Subjects {
		subject := domain.RoleBindingSubject{TenantID: row.TenantID, NodeID: row.NodeID, IngressPointID: row.IngressPointID, SubjectID: row.SubjectID}
		if row.TenantID != scope.TenantID || row.NodeID != scope.NodeID || !subject.Valid() {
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

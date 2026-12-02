package main

import (
	"context"
	"errors"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
)

func (s objectLibraryLifecycle) references(ctx context.Context, actor string, scope domain.ObjectLibraryScope) (*v1.ObjectLibraryReferences, error) {
	read, err := objectLibraryReadScope(ctx, s.authorizer, actor, scope.TenantID, domain.ObjectLibraryResourceID(scope.TenantID, scope.LibraryID))
	if err != nil {
		return nil, err
	}
	refs, err := s.store.LookupObjectLibraryReferences(ctx, read)
	if err != nil {
		return nil, err
	}
	out := &v1.ObjectLibraryReferences{TenantId: scope.TenantID, LibraryId: scope.LibraryID}
	for _, row := range refs.Policies {
		policy, err := objectLibraryReadScope(ctx, s.authorizer, actor, scope.TenantID, row.ResourceID)
		if errors.Is(err, controller.ErrForbidden) {
			out.HasHiddenReferences = true
			continue
		}
		if err != nil {
			return nil, err
		}
		if policy.AuthorizationFence != read.AuthorizationFence {
			return nil, controller.ErrAuthorizationChanged
		}
		out.Policies = append(out.Policies, &v1.ObjectLibraryPolicyReference{ResourceId: row.ResourceID, Name: row.Name,
			DraftRevision: row.DraftRevision, PublishedRevision: row.PublishedRevision})
	}
	visible := map[string]map[domain.RoleBindingSubject]string{}
	for _, subject := range refs.Devices {
		names, found := visible[subject.NodeID]
		if !found {
			names, err = inventory.ReferenceSubjectNames(ctx, s.authorizer, s.store, actor, read.AuthorizationFence, scope.TenantID, subject.NodeID)
			if err != nil && !errors.Is(err, controller.ErrForbidden) {
				return nil, err
			}
			visible[subject.NodeID] = names
		}
		name, canRead := names[subject]
		if !canRead {
			out.HasHiddenReferences = true
			continue
		}
		out.Devices = append(out.Devices, &v1.ObjectLibraryDeviceReference{NodeId: subject.NodeID, IngressPointId: subject.IngressPointID,
			SubjectId: subject.SubjectID, Name: name})
	}
	return out, nil
}

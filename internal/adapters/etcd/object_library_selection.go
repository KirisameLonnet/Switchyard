package etcd

import (
	"context"

	"switchyard/internal/auth/authorizer"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// Only new members need to be selected from current resources. A historical
// group may be retained or edited after a member ceases to be available.
func (s *Store) validateObjectLibraryMembers(ctx context.Context, request controller.AtomicCommit, library, before domain.ObjectLibraryIntent) error {
	if len(library.RoleGroups)+len(library.EgressGroups) == 0 {
		return nil
	}
	auth, err := authorizer.New(s)
	if err != nil {
		return err
	}
	roles := map[domain.LibraryRoleMember]bool{}
	egresses := map[string]bool{}
	for _, group := range before.RoleGroups {
		for _, member := range group.Members {
			roles[member] = true
		}
	}
	for _, group := range before.EgressGroups {
		for _, id := range group.EgressIDs {
			egresses[id] = true
		}
	}
	for _, group := range library.RoleGroups {
		for _, member := range group.Members {
			if roles[member] {
				continue
			}
			query := domain.InventoryCatalogQuery{Kind: domain.InventoryCatalogSubjects, TenantID: library.TenantID, NodeID: member.NodeID}
			grant, err := auth.AuthorizeInventoryCatalog(ctx, request.ActorID, query)
			if err != nil {
				return err
			}
			fence, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, domain.AuthUseRequest{
				ActorID: request.ActorID, TenantID: library.TenantID, ResourceID: query.AuthorizationResource(), Operation: query.Operation(),
			}, grant.Decision)
			if err != nil || fence != request.AuthorizationFence {
				return controller.ErrAuthorizationChanged
			}
			row, err := s.LookupIngressSubject(ctx, library.TenantID, member.SubjectID, request.ActorID, fence)
			if err != nil {
				return err
			}
			if row == nil || row.Discovery == nil || row.NodeID != member.NodeID || row.IngressPointID != member.IngressPointID {
				return controller.RejectCompilation(compiler.CompileDiagnostic{Code: "stale-input", Field: "roleGroup", Details: "the selected managed device is unavailable in its ingress scope"})
			}
			roles[member] = true
		}
	}
	for _, group := range library.EgressGroups {
		for _, id := range group.EgressIDs {
			if egresses[id] {
				continue
			}
			resource := domain.EgressTargetResourceID(library.TenantID, id)
			if err := useDevicePolicyGrant(ctx, auth.AuthorizeIntentRead, request, resource, controller.IntentReadOperation); err != nil {
				return err
			}
			state, err := s.readEgressRegistration(ctx, controller.AtomicIntentRead{TenantID: library.TenantID, ResourceID: resource, AuthorizationFence: request.AuthorizationFence})
			if err != nil {
				return err
			}
			if state.storage.Record.Revision == 0 || state.storage.Record.Archived || state.storage.Record.EgressID != id {
				return controller.RejectCompilation(compiler.CompileDiagnostic{Code: "stale-input", Field: "egressGroup", Details: "the selected registered egress is unavailable"})
			}
			egresses[id] = true
		}
	}
	return nil
}

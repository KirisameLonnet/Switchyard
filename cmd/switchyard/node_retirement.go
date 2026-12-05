package main

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	khttp "github.com/go-kratos/kratos/v2/transport/http"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/browserwrite"
	"switchyard/internal/service/inventory"
)

func attachNodeRetirement(server *khttp.Server, origin string, auth inventory.Authenticator, authz *authorizer.Authorizer, store *etcd.Store) error {
	const previewPath = "/v1/node-enrollment:previewRetirement"
	const retirePath = "/v1/node-enrollment:retire"
	write := khttp.NewServer(khttp.Timeout(15 * time.Second))
	write.Route("/").POST(previewPath, func(ctx khttp.Context) error {
		actor, err := tenantMemberActor(ctx, auth)
		if err != nil {
			return err
		}
		var request v1.PreviewNodeRetirementRequest
		if err := bindPolicyPackageHTTP(ctx, &request, 8<<10); err != nil {
			return nodeRetirementError(controller.ErrInvalidRequest)
		}
		scope := domain.NodeRecoveryScope{TenantID: request.TenantId, NodeID: request.NodeId, NamespaceID: request.NamespaceId}
		khttp.SetOperation(ctx, v1.OperationNodeRetirementServicePreviewNodeRetirement)
		fence, err := authorizeNodeRetirement(ctx, authz, actor, scope)
		if err != nil {
			return nodeRetirementError(err)
		}
		preview, err := store.PreviewNodeRetirement(ctx, scope, actor, fence)
		if err != nil {
			return nodeRetirementError(err)
		}
		blockers := make([]*v1.NodeRetirementBlocker, 0, len(preview.Blockers))
		for _, blocker := range preview.Blockers {
			references, err := nodeRetirementVisibleReferences(ctx, authz, store, scope, actor, fence, blocker)
			if err != nil {
				return nodeRetirementError(err)
			}
			blockers = append(blockers, &v1.NodeRetirementBlocker{Reason: blocker.Reason, Count: blocker.Count, References: references})
		}
		return ctx.Result(http.StatusOK, &v1.NodeRetirementPreview{TenantId: scope.TenantID, NodeId: scope.NodeID, NamespaceId: scope.NamespaceID,
			CanRetire: preview.PlanDigest != "" && len(blockers) == 0, Blockers: blockers, PlanDigest: preview.PlanDigest})
	})
	write.Route("/").POST(retirePath, func(ctx khttp.Context) error {
		actor, err := tenantMemberActor(ctx, auth)
		if err != nil {
			return err
		}
		var input v1.RetireNodeRequest
		if err := bindPolicyPackageHTTP(ctx, &input, 8<<10); err != nil {
			return nodeRetirementError(controller.ErrInvalidRequest)
		}
		scope := domain.NodeRecoveryScope{TenantID: input.TenantId, NodeID: input.NodeId, NamespaceID: input.NamespaceId}
		request := domain.NodeRetirementRequest{Scope: scope, PlanDigest: input.PlanDigest, OperationID: input.OperationId}
		if !request.Valid() {
			return nodeRetirementError(controller.ErrInvalidRequest)
		}
		khttp.SetOperation(ctx, v1.OperationNodeRetirementServiceRetireNode)
		fence, err := authorizeNodeRetirement(ctx, authz, actor, scope)
		if err != nil {
			return nodeRetirementError(err)
		}
		if err := store.RetireNode(ctx, request, actor, fence); err != nil {
			return nodeRetirementError(err)
		}
		return ctx.Result(http.StatusOK, &v1.NodeRetirementResult{TenantId: scope.TenantID, NodeId: scope.NodeID, NamespaceId: scope.NamespaceID,
			State: "disabled", CleanupState: "not-verified"})
	})
	guard, err := browserwrite.NewRestricted(origin, write)
	if err != nil {
		return err
	}
	server.Handle(previewPath, guard)
	server.Handle(retirePath, guard)
	attachPFScopeRetirementRoutes(server, write, guard, auth, authz, store)
	return nil
}

func nodeRetirementVisibleReferences(ctx context.Context, authz *authorizer.Authorizer, store *etcd.Store, scope domain.NodeRecoveryScope,
	actor string, fence domain.AuthFencePreconditions, blocker domain.NodeRetirementBlocker,
) ([]*v1.NodeRetirementReference, error) {
	const displayLimit = 5
	var items []*v1.NodeRetirementReference
	if blocker.Reason == "registered-roles" {
		query := domain.InventoryCatalogQuery{Kind: domain.InventoryCatalogSubjects, TenantID: scope.TenantID, NodeID: scope.NodeID}
		grant, err := authz.AuthorizeInventoryCatalog(ctx, actor, query)
		if errors.Is(err, controller.ErrForbidden) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		authorized, err := observedTopologyFence(grant, actor, scope.TenantID, scope.NodeID, domain.AuthOperationInventorySubjectList)
		if err != nil || authorized != fence {
			return nil, controller.ErrAuthorizationChanged
		}
		view, err := store.ListInventoryCatalog(ctx, query, actor, fence)
		if err != nil {
			return nil, err
		}
		for _, subject := range view.Subjects {
			if len(items) == displayLimit {
				break
			}
			if !slices.Contains(blocker.IDs, subject.SubjectID) {
				continue
			}
			name := subject.ObservedName
			if subject.Alias != nil && *subject.Alias != "" {
				name = *subject.Alias
			}
			if name == "" && len(subject.ObservedAddresses) > 0 {
				name = subject.ObservedAddresses[0]
			}
			if name != "" {
				items = append(items, &v1.NodeRetirementReference{Kind: "device", Id: subject.SubjectID, Name: name})
			}
		}
		return items, nil
	}
	if blocker.Reason != "resource-references" {
		return nil, nil
	}
	for _, id := range blocker.IDs[:min(len(blocker.IDs), 4*displayLimit)] {
		if len(items) == displayLimit {
			break
		}
		grant, err := authz.AuthorizeIntentRead(ctx, actor, scope.TenantID, id)
		if errors.Is(err, controller.ErrForbidden) {
			continue
		}
		if err != nil {
			return nil, err
		}
		authorized, err := observedTopologyFence(grant, actor, scope.TenantID, id, controller.IntentReadOperation)
		if err != nil || authorized != fence {
			return nil, controller.ErrAuthorizationChanged
		}
		read := controller.AtomicIntentRead{TenantID: scope.TenantID, ResourceID: id, AuthorizationFence: fence}
		var item *v1.NodeRetirementReference
		switch {
		case domain.IsEgressTargetResourceID(id):
			row, found, err := store.LookupEgressRegistration(ctx, read, nil)
			if err != nil {
				return nil, err
			}
			if found {
				item = &v1.NodeRetirementReference{Kind: "egress", Id: row.EgressID, Name: row.Name}
			}
		case domain.IsObjectLibraryResourceID(id):
			row, found, err := store.LookupObjectLibraryMetadata(ctx, read)
			if err != nil {
				return nil, err
			}
			if found {
				item = &v1.NodeRetirementReference{Kind: "object-library", Id: row.LibraryID, Name: row.Name}
			}
		case domain.IsEnrolledPolicyTargetResourceID(id), domain.IsRoleBindingResourceID(id):
			continue // Already links to the affected node's device list.
		default:
			row, found, err := store.LookupPolicyPackage(ctx, read)
			if err != nil {
				return nil, err
			}
			if found && row.Name != "" {
				item = &v1.NodeRetirementReference{Kind: "policy", Id: id, Name: row.Name}
			}
		}
		if item != nil {
			items = append(items, item)
		}
	}
	return items, nil
}

func authorizeNodeRetirement(ctx context.Context, authz *authorizer.Authorizer, actor string, scope domain.NodeRecoveryScope) (domain.AuthFencePreconditions, error) {
	if !domain.ValidNodeRetirementScope(scope) {
		return domain.AuthFencePreconditions{}, controller.ErrInvalidRequest
	}
	grant, err := authz.AuthorizeTenantManage(ctx, actor, scope.TenantID)
	if err != nil {
		return domain.AuthFencePreconditions{}, err
	}
	return controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, domain.AuthUseRequest{TenantID: scope.TenantID,
		ResourceID: scope.TenantID, ActorID: actor, Operation: domain.AuthOperationTenantManage}, grant.Decision)
}

func nodeRetirementError(err error) error {
	switch {
	case errors.Is(err, controller.ErrInvalidRequest):
		return kerrors.BadRequest("NODE_RETIREMENT_INVALID", "A valid node and retirement plan are required")
	case errors.Is(err, controller.ErrForbidden):
		return kerrors.Forbidden("PERMISSION_DENIED", "Tenant management permission is required")
	case errors.Is(err, domain.ErrNodeRetirementNotFound):
		return kerrors.NotFound("NODE_RETIREMENT_NOT_FOUND", "Node not found in the requested scope")
	case errors.Is(err, domain.ErrNodeRetirementChanged), errors.Is(err, controller.ErrAuthorizationChanged):
		return kerrors.Conflict("NODE_RETIREMENT_CHANGED", "Node or retirement plan changed")
	case errors.Is(err, domain.ErrNodeRetirementBlocked):
		return kerrors.Conflict("NODE_RETIREMENT_BLOCKED", "Node references or cleanup could not be cleared")
	default:
		return kerrors.ServiceUnavailable("NODE_RETIREMENT_UNAVAILABLE", "Node retirement outcome is unavailable")
	}
}

package main

import (
	"context"
	"errors"
	"net/http"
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
			blockers = append(blockers, &v1.NodeRetirementBlocker{Reason: blocker.Reason, Count: blocker.Count})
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
	return nil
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

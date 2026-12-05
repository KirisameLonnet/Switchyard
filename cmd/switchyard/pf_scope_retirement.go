package main

import (
	"context"
	"net/http"
	"time"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	khttp "github.com/go-kratos/kratos/v2/transport/http"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
)

var pfIsolationMethods = map[v1.PFIsolationMethod]string{
	v1.PFIsolationMethod_PF_ISOLATION_METHOD_DISCONNECTED:        "disconnected",
	v1.PFIsolationMethod_PF_ISOLATION_METHOD_POWERED_OFF:         "powered-off",
	v1.PFIsolationMethod_PF_ISOLATION_METHOD_VIRTUAL_NIC_REMOVED: "virtual-nic-removed",
	v1.PFIsolationMethod_PF_ISOLATION_METHOD_OTHER:               "other",
}

func attachPFScopeRetirementRoutes(server, write *khttp.Server, guard http.Handler, auth inventory.Authenticator, authz *authorizer.Authorizer, store *etcd.Store) {
	const previewPath = "/v1/node-enrollment:previewPFScopeRetirement"
	const retirePath = "/v1/node-enrollment:retirePFScope"
	write.Route("/").POST(previewPath, func(ctx khttp.Context) error {
		actor, err := tenantMemberActor(ctx, auth)
		if err != nil {
			return err
		}
		var input v1.PreviewNodeRetirementRequest
		if bindPolicyPackageHTTP(ctx, &input, 8<<10) != nil {
			return nodeRetirementError(controller.ErrInvalidRequest)
		}
		khttp.SetOperation(ctx, v1.OperationNodeRetirementServicePreviewPFScopeRetirement)
		scope := domain.NodeRecoveryScope{TenantID: input.TenantId, NodeID: input.NodeId, NamespaceID: input.NamespaceId}
		fence, err := authorizeNodeRetirement(ctx, authz, actor, scope)
		if err != nil {
			return nodeRetirementError(err)
		}
		preview, work, err := store.PreviewPFScopeRetirement(ctx, scope, actor, fence)
		if err != nil {
			return nodeRetirementError(err)
		}
		result := &v1.PFScopeRetirementPreview{ConfirmationName: domain.PFScopeRetirementName(scope),
			Preview: &v1.NodeRetirementPreview{TenantId: scope.TenantID, NodeId: scope.NodeID, NamespaceId: scope.NamespaceID,
				CanRetire: preview.PlanDigest != "" && len(preview.Blockers) == 0, PlanDigest: preview.PlanDigest}}
		for _, blocker := range preview.Blockers {
			result.Preview.Blockers = append(result.Preview.Blockers, &v1.NodeRetirementBlocker{Reason: blocker.Reason, Count: blocker.Count})
		}
		if work != nil {
			result.Work = pfScopeRetirementResult(*work)
		}
		return ctx.Result(http.StatusOK, result)
	})
	write.Route("/").POST(retirePath, func(ctx khttp.Context) error {
		actor, err := tenantMemberActor(ctx, auth)
		if err != nil {
			return err
		}
		stepUp, ok := auth.(interface{ RequireRetirementStepUp(context.Context) error })
		if !ok || stepUp.RequireRetirementStepUp(ctx) != nil {
			return kerrors.Forbidden("RETIREMENT_STEP_UP_REQUIRED", "Recent password verification is required")
		}
		var input v1.RetirePFScopeRequest
		if bindPolicyPackageHTTP(ctx, &input, 8<<10) != nil || input.Retirement == nil || input.Isolation == nil {
			return nodeRetirementError(controller.ErrInvalidRequest)
		}
		khttp.SetOperation(ctx, v1.OperationNodeRetirementServiceRetirePFScope)
		r := input.Retirement
		scope := domain.NodeRecoveryScope{TenantID: r.TenantId, NodeID: r.NodeId, NamespaceID: r.NamespaceId}
		at, err := time.Parse(time.RFC3339Nano, input.Isolation.IsolatedAt)
		if err != nil {
			return nodeRetirementError(controller.ErrInvalidRequest)
		}
		request := domain.PFScopeRetirementRequest{
			NodeRetirementRequest: domain.NodeRetirementRequest{Scope: scope, PlanDigest: r.PlanDigest, OperationID: r.OperationId},
			ConfirmationName:      input.ConfirmationName,
			Isolation:             domain.PFIsolationDeclaration{Method: pfIsolationMethods[input.Isolation.Method], Location: input.Isolation.Location, IsolatedAt: at.UTC()},
		}
		fence, err := authorizeNodeRetirement(ctx, authz, actor, scope)
		if err != nil {
			return nodeRetirementError(err)
		}
		work, err := store.RetirePFScope(ctx, request, actor, fence)
		if err != nil {
			return nodeRetirementError(err)
		}
		return ctx.Result(http.StatusOK, pfScopeRetirementResult(work))
	})
	server.Handle(previewPath, guard)
	server.Handle(retirePath, guard)
}

func pfScopeRetirementResult(work domain.PFScopeRetirementWork) *v1.PFScopeRetirementWork {
	var method v1.PFIsolationMethod
	for code, name := range pfIsolationMethods {
		if name == work.Isolation.Method {
			method = code
			break
		}
	}
	return &v1.PFScopeRetirementWork{WorkId: work.ID, IsolationState: "operator-declared-unverified", PeerCleanupState: work.PeerCleanup,
		Result: &v1.NodeRetirementResult{TenantId: work.Scope.TenantID, NodeId: work.Scope.NodeID, NamespaceId: work.Scope.NamespaceID,
			State: "disabled", CleanupState: "not-verified"}, Isolation: &v1.PFIsolationDeclaration{Method: method,
			Location: work.Isolation.Location, IsolatedAt: work.Isolation.IsolatedAt.UTC().Format(time.RFC3339Nano)}}
}

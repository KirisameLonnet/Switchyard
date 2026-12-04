package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"time"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/browserwrite"
	"switchyard/internal/service/inventory"
	"switchyard/internal/service/planerror"
	"switchyard/internal/service/preview"
)

func attachPolicyPreparationHTTP(server *khttp.Server, origin string, store *etcd.Store, auth inventory.Authenticator, authorize *authorizer.Authorizer) error {
	withAuthorization := func(ctx khttp.Context, tenant, resource string, callback func(context.Context, controller.AtomicCommit) (etcd.PolicyPreparationView, error)) error {
		ctx.Response().Header().Set("Cache-Control", "no-store")
		if tenant == "" || resource == "" || len(tenant) > 256 || len(resource) > 256 {
			return kerrors.BadRequest("INVALID_REQUEST", "Invalid policy scope")
		}
		principal, err := auth.Authenticate(ctx)
		if errors.Is(err, inventory.ErrUnauthenticated) || err == nil && principal.ID == "" {
			return kerrors.Unauthorized("UNAUTHENTICATED", "Authentication is required")
		}
		if err != nil {
			return kerrors.ServiceUnavailable("AUTHENTICATION_UNAVAILABLE", "Authentication is unavailable")
		}
		grant, err := authorize.AuthorizeCommit(ctx, principal.ID, tenant, resource)
		if errors.Is(err, controller.ErrForbidden) {
			return kerrors.Forbidden("PERMISSION_DENIED", "Access is denied")
		}
		if err != nil {
			return kerrors.ServiceUnavailable("AUTHORIZATION_UNAVAILABLE", "Authorization is unavailable")
		}
		fence, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, domain.AuthUseRequest{TenantID: tenant, ResourceID: resource,
			ActorID: principal.ID, Operation: controller.CommitIntentOperation}, grant.Decision)
		if err != nil {
			return kerrors.ServiceUnavailable("AUTHORIZATION_UNAVAILABLE", "Authorization is unavailable")
		}
		state, err := callback(ctx, controller.AtomicCommit{TenantID: tenant, ResourceID: resource, ActorID: principal.ID, AuthorizationFence: fence})
		switch {
		case errors.Is(err, etcd.ErrPreparationNotFound):
			return kerrors.NotFound("NOT_FOUND", "Preparation not found")
		case errors.Is(err, etcd.ErrPreparationBusy):
			return kerrors.Conflict("PREPARATION_BUSY", "A preparation is already in progress")
		case errors.Is(err, controller.ErrRevisionConflict), errors.Is(err, controller.ErrIdempotencyConflict):
			return kerrors.Conflict("PREPARATION_CHANGED", "Preparation inputs changed")
		case errors.Is(err, controller.ErrInvalidRequest):
			return kerrors.BadRequest("INVALID_REQUEST", "Invalid preparation request")
		case errors.Is(err, controller.ErrPlanRejected):
			if diagnostic, ok := controller.CompilationRejectionDiagnostic(err); ok && diagnostic.Code == compiler.OPNsenseDNSAliasExpiryUnsupported {
				return planerror.Rejected(err)
			}
			return kerrors.New(http.StatusPreconditionFailed, "PREPARATION_REJECTED", "The candidate cannot be prepared")
		case err != nil:
			return kerrors.ServiceUnavailable("PREPARATION_UNAVAILABLE", "Native preparation is unavailable")
		}
		return ctx.Result(http.StatusOK, &v1.PolicyPreparationView{
			PreparationId: state.JobID, State: state.State, NodeId: state.NodeID, ExpiresAt: state.ExpiresAt, FailureCode: state.FailureCode,
		})
	}
	write := khttp.NewServer(khttp.Timeout(15 * time.Second))
	write.Route("/").POST("/v1/intent:prepare", func(ctx khttp.Context) error {
		invalid := kerrors.BadRequest("INVALID_REQUEST", "Invalid preparation request")
		r := ctx.Request()
		if r.Body == nil || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength > preview.MaxHTTPBody || r.Header.Get("Content-Encoding") != "" {
			return invalid
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/json" {
			return invalid
		}
		control := http.NewResponseController(ctx.Response())
		if err := control.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			return invalid
		}
		defer func() { _ = control.SetReadDeadline(time.Time{}) }()
		raw, err := io.ReadAll(io.LimitReader(r.Body, preview.MaxHTTPBody+1))
		var fields map[string]json.RawMessage
		var revision string
		var input v1.StartPolicyPreparationRequest
		if err != nil || len(raw) > preview.MaxHTTPBody || json.Unmarshal(raw, &fields) != nil || len(fields) != 5 ||
			json.Unmarshal(fields["expectedRevision"], &revision) != nil || protojson.Unmarshal(raw, &input) != nil ||
			strconv.FormatUint(input.ExpectedRevision, 10) != revision {
			return invalid
		}
		for _, field := range []string{"tenantId", "resourceId", "candidate", "operationId"} {
			if len(fields[field]) == 0 {
				return invalid
			}
		}
		return withAuthorization(ctx, input.TenantId, input.ResourceId, func(ctx context.Context, r controller.AtomicCommit) (etcd.PolicyPreparationView, error) {
			r.ExpectedRevision, r.Content = input.ExpectedRevision, input.Candidate
			return store.StartPolicyPreparation(ctx, r, input.OperationId)
		})
	})
	guard, err := browserwrite.NewRestricted(origin, write)
	if err != nil {
		return err
	}
	server.Handle("/v1/intent:prepare", guard)
	server.Route("/").GET("/v1/intent/preparation", func(ctx khttp.Context) error {
		r := ctx.Request()
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(r.URL.RawQuery) > 4096 || r.ContentLength != 0 || len(query) != 3 || len(query["tenantId"]) != 1 ||
			len(query["resourceId"]) != 1 || len(query["preparationId"]) != 1 {
			return kerrors.BadRequest("INVALID_REQUEST", "Invalid preparation scope")
		}
		return withAuthorization(ctx, query.Get("tenantId"), query.Get("resourceId"), func(ctx context.Context, r controller.AtomicCommit) (etcd.PolicyPreparationView, error) {
			return store.GetPolicyPreparation(ctx, r, query.Get("preparationId"))
		})
	})
	return nil
}

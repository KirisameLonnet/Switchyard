package main

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"time"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/browserwrite"
	"switchyard/internal/service/inventory"
)

func attachIngressSubjectAliases(server *khttp.Server, origin string, auth inventory.Authenticator, authz *authorizer.Authorizer, store *etcd.Store) error {
	const path = "/v1/inventory/subject:rename"
	write := khttp.NewServer(khttp.Timeout(15 * time.Second))
	write.Route("/").POST(path, func(ctx khttp.Context) error {
		actor, err := tenantMemberActor(ctx, auth)
		if err != nil {
			return err
		}
		request, err := readIngressSubjectAliasRequest(ctx)
		if err != nil {
			return err
		}
		use := domain.AuthUseRequest{TenantID: request.TenantID, ActorID: actor, ResourceID: request.NodeID, Operation: domain.AuthOperationInventoryRenameSubject}
		unavailable := kerrors.ServiceUnavailable("AUTHORIZATION_UNAVAILABLE", "Authorization is unavailable")
		for range 3 {
			grant, err := authz.AuthorizeIngressSubjectAlias(ctx, actor, request)
			if errors.Is(err, controller.ErrForbidden) {
				return kerrors.Forbidden("PERMISSION_DENIED", "Access is denied")
			}
			if err != nil {
				return unavailable
			}
			fence, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, use, grant.Decision)
			if err != nil {
				return unavailable
			}
			subject, err := store.UpdateIngressSubjectAlias(ctx, request, actor, fence)
			switch {
			case errors.Is(err, controller.ErrAuthorizationChanged):
				continue
			case errors.Is(err, controller.ErrAuthorizationUnknown):
				return unavailable
			case errors.Is(err, controller.ErrRevisionConflict), errors.Is(err, controller.ErrIdempotencyConflict):
				return kerrors.Conflict("ALIAS_CHANGED", "The device name or operation has changed")
			case err != nil:
				return kerrors.ServiceUnavailable("OUTCOME_UNKNOWN", "Device name change outcome is unavailable")
			case subject == nil:
				return kerrors.NotFound("NOT_FOUND", "Device not found in the requested scope")
			}
			return ctx.Result(http.StatusOK, &v1.UpdateIngressSubjectAliasResponse{Subject: &v1.IngressSubject{
				TenantId: subject.TenantID, NodeId: subject.NodeID, IngressPointId: subject.IngressPointID, SubjectId: subject.SubjectID,
				Alias: subject.Alias, AliasRevision: subject.AliasRevision, ManagementState: v1.ManagementState_MANAGEMENT_STATE_UNMANAGED,
			}})
		}
		return unavailable
	})
	guard, err := browserwrite.NewRestricted(origin, write)
	if err != nil {
		return err
	}
	server.Handle(path, guard)
	return nil
}

func readIngressSubjectAliasRequest(ctx khttp.Context) (domain.UpdateIngressSubjectAlias, error) {
	var empty domain.UpdateIngressSubjectAlias
	r := ctx.Request()
	const bodyLimit = 8 << 10
	invalid := kerrors.BadRequest("INVALID_REQUEST", "A valid device name and revision are required")
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || r.Body == nil || r.URL.RawQuery != "" || r.URL.ForceQuery ||
		r.ContentLength > bodyLimit || r.Header.Get("Content-Encoding") != "" {
		return empty, invalid
	}
	response := http.NewResponseController(ctx.Response())
	if err := response.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return empty, invalid
	}
	defer func() { _ = response.SetReadDeadline(time.Time{}) }()
	raw, err := io.ReadAll(io.LimitReader(r.Body, bodyLimit+1))
	var in v1.UpdateIngressSubjectAliasRequest
	var shape map[string]json.RawMessage
	var expected string
	if err != nil || len(raw) > bodyLimit || json.Unmarshal(raw, &shape) != nil || protojson.Unmarshal(raw, &in) != nil || in.Alias == nil ||
		json.Unmarshal(shape["expectedRevision"], &expected) != nil || expected != strconv.FormatUint(in.ExpectedRevision, 10) {
		return empty, invalid
	}
	request := domain.UpdateIngressSubjectAlias{TenantID: in.TenantId, NodeID: in.NodeId, SubjectID: in.SubjectId, Alias: *in.Alias,
		ExpectedRevision: in.ExpectedRevision, OperationID: in.OperationId}
	if !request.Valid() {
		return empty, invalid
	}
	return request, nil
}

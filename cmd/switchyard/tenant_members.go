package main

import (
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
	"google.golang.org/protobuf/proto"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/adapters/postgres"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/controller"
	"switchyard/internal/service/browserwrite"
	"switchyard/internal/service/inventory"
)

const tenantMemberBodyLimit = 192 << 10

func attachTenantMembers(server *khttp.Server, config serveConfig, auth inventory.Authenticator, authz *authorizer.Authorizer, store *etcd.Store, ledger *postgres.GrantLedger, admission identityAdmission) error {
	publisher, err := grantadmin.New(ledger, store, config.Recovery.Epoch)
	if err != nil {
		return err
	}
	manager, err := grantadmin.NewMemberManager(ledger, store, authz, publisher, config.Ory.PrincipalBinding)
	if err != nil {
		return err
	}
	serviceNodes := make(map[[2]string]string, len(config.RoutedReceiptNodes))
	for _, node := range config.RoutedReceiptNodes {
		serviceNodes[[2]string{node.Scope.TenantID, "mtls:v1:" + node.CertificateSHA256}] = node.Scope.NodeID
	}
	memberMessage := func(tenant string, member grantadmin.Member) *v1.TenantMember {
		out := tenantMemberMessage(member)
		out.ServiceNodeId = serviceNodes[[2]string{tenant, member.ActorID}]
		return out
	}
	server.Route("/").GET("/v1/tenant-members", func(ctx khttp.Context) error {
		actor, err := tenantMemberActor(ctx, auth)
		if err != nil {
			return err
		}
		r := ctx.Request()
		if len(r.URL.RawQuery) > 1024 || r.ContentLength != 0 {
			return tenantMemberError(grantadmin.ErrInvalid)
		}
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(query) != 1 || len(query["tenantId"]) != 1 {
			return tenantMemberError(grantadmin.ErrInvalid)
		}
		tenant := query.Get("tenantId")
		list, err := manager.List(ctx, actor, tenant)
		if err != nil {
			return tenantMemberError(err)
		}
		members := make([]*v1.TenantMember, 0, len(list.Members))
		for _, member := range list.Members {
			members = append(members, memberMessage(tenant, member))
		}
		return ctx.Result(http.StatusOK, &v1.ListTenantMembersResponse{TenantId: tenant, AuthorizationRevision: list.Revision, Members: members})
	})
	write := khttp.NewServer(khttp.Timeout(15 * time.Second))
	write.Route("/").POST("/v1/tenant-members:preview", func(ctx khttp.Context) error {
		actor, err := tenantMemberActor(ctx, auth)
		if err != nil {
			return err
		}
		var input v1.PreviewTenantMemberChangeRequest
		change, err := readTenantMemberChange(ctx, &input, input.GetChange)
		if err != nil {
			return tenantMemberError(err)
		}
		preview, err := manager.Preview(ctx, actor, change)
		if err != nil {
			return tenantMemberError(err)
		}
		return ctx.Result(http.StatusOK, &v1.PreviewTenantMemberChangeResponse{PlanDigest: preview.PlanDigest,
			Before: memberMessage(change.TenantID, preview.Before), After: memberMessage(change.TenantID, preview.After)})
	})
	write.Route("/").POST("/v1/tenant-members:submit", func(ctx khttp.Context) error {
		actor, err := tenantMemberActor(ctx, auth)
		if err != nil {
			return err
		}
		var input v1.SubmitTenantMemberChangeRequest
		change, err := readTenantMemberChange(ctx, &input, input.GetChange)
		if err != nil {
			return tenantMemberError(err)
		}
		revision, err := manager.Submit(ctx, actor, input.OperationId, input.PlanDigest, change)
		if err != nil {
			return tenantMemberError(err)
		}
		return ctx.Result(http.StatusOK, &v1.SubmitTenantMemberChangeResponse{AuthorizationRevision: revision})
	})
	guard, err := browserwrite.NewRestricted(config.BrowserOrigin, admission.guard(write))
	if err != nil {
		return err
	}
	submit, err := browserwrite.NewRestricted(config.BrowserOrigin, admission.guardAccessChange(write))
	if err != nil {
		return err
	}
	server.Handle("/v1/tenant-members:preview", guard)
	server.Handle("/v1/tenant-members:submit", submit)
	return nil
}

func tenantMemberActor(ctx khttp.Context, auth inventory.Authenticator) (string, error) {
	ctx.Response().Header().Set("Cache-Control", "no-store")
	actor, err := auth.Authenticate(ctx)
	if errors.Is(err, inventory.ErrUnauthenticated) || err == nil && actor.ID == "" {
		return "", kerrors.Unauthorized("UNAUTHENTICATED", "Authentication is required")
	}
	if err != nil {
		return "", kerrors.ServiceUnavailable("AUTHENTICATION_UNAVAILABLE", "Authentication is unavailable")
	}
	return actor.ID, nil
}

func readTenantMemberChange(ctx khttp.Context, message proto.Message, getChange func() *v1.TenantMemberChange) (grantadmin.MemberChange, error) {
	var result grantadmin.MemberChange
	r := ctx.Request()
	if r.Body == nil || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength > tenantMemberBodyLimit || r.Header.Get("Content-Encoding") != "" {
		return result, grantadmin.ErrInvalid
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return result, grantadmin.ErrInvalid
	}
	control := http.NewResponseController(ctx.Response())
	if err := control.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return result, grantadmin.ErrInvalid
	}
	defer func() { _ = control.SetReadDeadline(time.Time{}) }()
	raw, err := io.ReadAll(io.LimitReader(r.Body, tenantMemberBodyLimit+1))
	var shape struct {
		Change struct {
			ExpectedRevision string `json:"expectedRevision"`
		}
	}
	if err != nil || len(raw) > tenantMemberBodyLimit || json.Unmarshal(raw, &shape) != nil || protojson.Unmarshal(raw, message) != nil {
		return result, grantadmin.ErrInvalid
	}
	change := getChange()
	if change == nil || change.ExpectedRevision == 0 || shape.Change.ExpectedRevision != strconv.FormatUint(change.ExpectedRevision, 10) {
		return result, grantadmin.ErrInvalid
	}
	result = grantadmin.MemberChange{TenantID: change.TenantId, ExpectedRevision: change.ExpectedRevision,
		ActorID: change.GetActorId(), Username: change.GetUsername(), Grants: make([]grantadmin.MemberGrant, 0, len(change.Grants))}
	for _, grant := range change.Grants {
		if grant == nil {
			return grantadmin.MemberChange{}, grantadmin.ErrInvalid
		}
		result.Grants = append(result.Grants, grantadmin.MemberGrant{ResourceID: grant.ResourceId, Operation: grant.Operation})
	}
	return result, nil
}

func tenantMemberMessage(member grantadmin.Member) *v1.TenantMember {
	grants := make([]*v1.TenantMemberGrant, 0, len(member.Grants))
	for _, grant := range member.Grants {
		grants = append(grants, &v1.TenantMemberGrant{ResourceId: grant.ResourceID, Operation: grant.Operation})
	}
	return &v1.TenantMember{ActorId: member.ActorID, Username: member.Username, AccountState: member.State, Grants: grants}
}

func tenantMemberError(err error) error {
	switch {
	case errors.Is(err, grantadmin.ErrInvalid), errors.Is(err, controller.ErrInvalidRequest):
		return kerrors.BadRequest("INVALID_REQUEST", "Invalid member change")
	case errors.Is(err, controller.ErrForbidden):
		return kerrors.Forbidden("PERMISSION_DENIED", "Access is denied")
	case errors.Is(err, grantadmin.ErrMemberNotFound):
		return kerrors.NotFound("MEMBER_NOT_FOUND", "Member account not found")
	case errors.Is(err, grantadmin.ErrLastAdministrator):
		return kerrors.Conflict("LAST_ADMINISTRATOR", "The tenant requires an active administrator")
	case errors.Is(err, grantadmin.ErrNoMemberChange):
		return kerrors.Conflict("NO_MEMBER_CHANGE", "Member permissions did not change")
	case errors.Is(err, grantadmin.ErrConflict):
		return kerrors.Conflict("MEMBER_CHANGE_CONFLICT", "Membership or the submitted change has changed")
	default:
		return kerrors.ServiceUnavailable("MEMBERSHIP_UNAVAILABLE", "Membership or the change outcome is unavailable")
	}
}

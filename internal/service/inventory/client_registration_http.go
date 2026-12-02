package inventory

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
	"switchyard/internal/service/browserwrite"
)

var ErrClientRegistrationChanged = errors.New("client observation or registration changed")

type ClientRegistrar interface {
	RegisterClient(context.Context, Principal, domain.RegisterInventoryClient) (*v1.IngressSubject, error)
}

func NewClientRegistrationHTTPHandler(origin string, auth Authenticator, registrar ClientRegistrar) (http.Handler, error) {
	if isNil(auth) || isNil(registrar) {
		return nil, errors.New("client registration requires authentication and storage")
	}
	server := khttp.NewServer(khttp.Timeout(15 * time.Second))
	server.Route("/").POST("/v1/inventory/client:register", func(ctx khttp.Context) error {
		ctx.Response().Header().Set("Cache-Control", "no-store")
		invalid := kerrors.BadRequest("INVALID_REQUEST", "A current device observation, name and operation are required")
		r := ctx.Request()
		const bodyLimit = 8 << 10
		if r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength > bodyLimit || r.Header.Get("Content-Encoding") != "" {
			return invalid
		}
		kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || kind != "application/json" {
			return invalid
		}
		deadline := time.Now().Add(5 * time.Second)
		if d, ok := r.Context().Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		controller := http.NewResponseController(ctx.Response())
		if controller.SetReadDeadline(deadline) != nil {
			return invalid
		}
		defer func() { _ = controller.SetReadDeadline(time.Time{}) }()
		raw, err := io.ReadAll(io.LimitReader(r.Body, bodyLimit+1))
		if err != nil || len(raw) > bodyLimit || !utf8.Valid(raw) {
			return invalid
		}
		var input v1.RegisterDiscoveredClientRequest
		if protojson.Unmarshal(raw, &input) != nil {
			return invalid
		}
		scope, source := inventoryRequestScope(&v1.GetInventoryObservationRequest{
			TenantId: input.TenantId, NodeId: input.NodeId, NamespaceId: input.NamespaceId,
			IngressPointId: input.IngressPointId, SourceKind: input.SourceKind, SourceKey: input.SourceKey,
		})
		request := domain.RegisterInventoryClient{Scope: scope, Alias: input.Alias, OperationID: input.OperationId,
			Discovery: domain.InventoryClientRegistration{NamespaceID: scope.NamespaceID, Source: source, CandidateID: input.CandidateId, ObservationDigest: input.ObservationSha256}}
		if !request.Valid() {
			return invalid
		}
		khttp.SetOperation(ctx, v1.OperationInventoryServiceRegisterDiscoveredClient)
		p, err := auth.Authenticate(ctx)
		if onlySentinel(err, ErrUnauthenticated) || err == nil && strings.TrimSpace(p.ID) == "" {
			return kerrors.Unauthorized("UNAUTHENTICATED", "Authentication is required")
		}
		if err != nil {
			return kerrors.ServiceUnavailable("AUTHENTICATION_UNAVAILABLE", "Authentication is unavailable")
		}
		subject, err := registrar.RegisterClient(ctx, p, request)
		switch {
		case errors.Is(err, ErrSubjectForbidden):
			return kerrors.Forbidden("PERMISSION_DENIED", "Access is denied")
		case errors.Is(err, ErrSubjectAuthorizationUnavailable):
			return kerrors.ServiceUnavailable("AUTHORIZATION_UNAVAILABLE", "Authorization is unavailable")
		case errors.Is(err, ErrClientRegistrationChanged):
			return kerrors.Conflict("INVENTORY_CHANGED", "Device observation or registration changed")
		case err != nil:
			return kerrors.ServiceUnavailable("OUTCOME_UNKNOWN", "Device registration outcome is unavailable")
		}
		return ctx.Result(http.StatusOK, &v1.RegisterDiscoveredClientResponse{Subject: subject, OperationId: request.OperationID})
	})
	return browserwrite.NewRestricted(origin, server)
}

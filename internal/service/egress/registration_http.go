package egress

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"time"

	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/protobuf/proto"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/controller"
	"switchyard/internal/service/browserwrite"
)

const (
	GetRegistrationPath    = "/v1/egress-registration"
	GetReferencesPath      = "/v1/egress-registration/references"
	CreateRegistrationPath = "/v1/egress-registrations"
	UpdateRegistrationPath = "/v1/egress-registration:update"
)

func NewRegistrationHTTPHandler(origin string, service *RegistrationService) (http.Handler, error) {
	if service == nil || nilValue(service.auth) || nilValue(service.authorizer) || nilValue(service.store) || nilValue(service.grants) {
		return nil, controller.ErrServiceNotConfigured
	}
	server := khttp.NewServer(khttp.Timeout(15 * time.Second))
	server.Route("/").GET(GetRegistrationPath, func(ctx khttp.Context) error {
		r := ctx.Request()
		if len(r.URL.RawQuery) > 4096 || !noBody(ctx.Response(), r) {
			return invalid()
		}
		values, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(values["tenantId"]) != 1 || len(values["resourceId"]) != 1 {
			return invalid()
		}
		in := &v1.GetEgressRegistrationRequest{TenantId: values.Get("tenantId"), ResourceId: values.Get("resourceId")}
		if raw, found := values["revision"]; found {
			if len(raw) != 1 || len(values) != 3 {
				return invalid()
			}
			parsed, err := strconv.ParseUint(raw[0], 10, 64)
			if err != nil {
				return invalid()
			}
			in.Revision = &parsed
		} else if len(values) != 2 {
			return invalid()
		}
		return invokeHTTP(ctx, in, v1.OperationEgressRegistrationServiceGetEgressRegistration, func(ctx context.Context, req proto.Message) (proto.Message, error) {
			return service.GetEgressRegistration(ctx, req.(*v1.GetEgressRegistrationRequest))
		})
	})
	server.Route("/").GET(GetReferencesPath, func(ctx khttp.Context) error {
		r := ctx.Request()
		if len(r.URL.RawQuery) > 4096 || !noBody(ctx.Response(), r) {
			return invalid()
		}
		values, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(values) != 2 || len(values["tenantId"]) != 1 || len(values["resourceId"]) != 1 {
			return invalid()
		}
		in := &v1.GetEgressReferencesRequest{TenantId: values.Get("tenantId"), ResourceId: values.Get("resourceId")}
		return invokeHTTP(ctx, in, v1.OperationEgressRegistrationServiceGetEgressReferences, func(ctx context.Context, req proto.Message) (proto.Message, error) {
			return service.GetEgressReferences(ctx, req.(*v1.GetEgressReferencesRequest))
		})
	})
	server.Route("/").POST(CreateRegistrationPath, func(ctx khttp.Context) error {
		in := &v1.CreateEgressRegistrationRequest{}
		if !readBody(ctx, in) {
			return invalid()
		}
		return invokeHTTP(ctx, in, v1.OperationEgressRegistrationServiceCreateEgressRegistration, func(ctx context.Context, req proto.Message) (proto.Message, error) {
			return service.CreateEgressRegistration(ctx, req.(*v1.CreateEgressRegistrationRequest))
		})
	})
	server.Route("/").POST(UpdateRegistrationPath, func(ctx khttp.Context) error {
		in := &v1.UpdateEgressRegistrationRequest{}
		if !readBody(ctx, in) {
			return invalid()
		}
		return invokeHTTP(ctx, in, v1.OperationEgressRegistrationServiceUpdateEgressRegistration, func(ctx context.Context, req proto.Message) (proto.Message, error) {
			return service.UpdateEgressRegistration(ctx, req.(*v1.UpdateEgressRegistrationRequest))
		})
	})
	guard, err := browserwrite.NewRestricted(origin, server)
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if req.Method == http.MethodGet && (req.URL.Path == GetRegistrationPath || req.URL.Path == GetReferencesPath) {
			server.ServeHTTP(w, req)
			return
		}
		guard.ServeHTTP(w, req)
	}), nil
}

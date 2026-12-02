package currentintent

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	khttp "github.com/go-kratos/kratos/v2/transport/http"
	v1 "switchyard/api/switchyard/v1"
)

// RegisterHTTP is the supported HTTP binding; raw queries are checked before
// generated decoders can ignore duplicate, aliased or unknown fields. The
// caller must provide trusted TLS, authentication and authorization wiring.
func RegisterHTTP(server *khttp.Server, service *Service) error {
	if server == nil || service == nil || nilValue(service.auth) || nilValue(service.query) {
		return fmt.Errorf("configured HTTP server and current intent service are required")
	}
	server.Route("/").GET("/v1/current-intent", func(ctx khttp.Context) error {
		ctx.Response().Header().Set("Cache-Control", "no-store")
		r := ctx.Request()
		if r == nil || r.URL == nil || len(r.URL.RawQuery) > 8*1024 || !noBody(ctx.Response(), r) {
			return invalid()
		}
		values, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(values["tenantId"]) != 1 || len(values["resourceId"]) != 1 {
			return invalid()
		}
		in := &v1.GetCurrentIntentRequest{TenantId: values.Get("tenantId"), ResourceId: values.Get("resourceId")}
		var revision uint64
		if revisions, present := values["revision"]; present {
			if len(values) != 3 || len(revisions) != 1 {
				return invalid()
			}
			revision, err = strconv.ParseUint(revisions[0], 10, 64)
			if err != nil || revision == 0 || strconv.FormatUint(revision, 10) != revisions[0] {
				return invalid()
			}
			in.Revision = new(revision)
		} else if len(values) != 2 {
			return invalid()
		}
		khttp.SetOperation(ctx, v1.OperationCurrentIntentServiceGetCurrentIntent)
		h := ctx.Middleware(func(ctx context.Context, value any) (any, error) {
			request, ok := value.(*v1.GetCurrentIntentRequest)
			if !ok || request == nil || request.TenantId != values.Get("tenantId") || request.ResourceId != values.Get("resourceId") ||
				request.GetRevision() != revision || (request.Revision != nil) != (revision != 0) {
				return nil, invalid()
			}
			return service.get(ctx, request)
		})
		out, err := h(ctx, in)
		if err != nil {
			return err
		}
		reply, ok := out.(*v1.GetCurrentIntentResponse)
		if !ok || reply == nil {
			return unavailable()
		}
		return ctx.Result(http.StatusOK, reply)
	})
	return nil
}

func noBody(writer http.ResponseWriter, request *http.Request) bool {
	if request.ContentLength > 0 || request.ContentLength < -1 || len(request.TransferEncoding) != 0 {
		return false
	}
	if request.Body == nil || request.Body == http.NoBody {
		return request.ContentLength == 0
	}
	if request.ProtoMajor != 2 || writer == nil {
		return false
	}
	deadline := time.Now().Add(time.Second)
	if d, ok := request.Context().Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	controller := http.NewResponseController(writer)
	if controller.SetReadDeadline(deadline) != nil {
		return false
	}
	defer func() { _ = controller.SetReadDeadline(time.Time{}) }()
	var probe [1]byte
	n, err := request.Body.Read(probe[:])
	return n == 0 && err == io.EOF
}

package work

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	khttp "github.com/go-kratos/kratos/v2/transport/http"
	v1 "switchyard/api/switchyard/v1"
)

// RegisterHTTP is the supported HTTP binding; it checks the raw query before
// generated binding could ignore duplicate, aliased or unknown parameters.
// Authentication, TLS and other deployment boundaries remain the caller's.
func RegisterHTTP(server *khttp.Server, service *Service) error {
	if server == nil || service == nil || nilValue(service.auth) || nilValue(service.query) {
		return fmt.Errorf("configured HTTP server and work service are required")
	}
	server.Route("/").GET("/v1/commit-work", func(ctx khttp.Context) error {
		r := ctx.Request()
		if r == nil || r.URL == nil || len(r.URL.RawQuery) > 10*1024 || !noBody(ctx.Response(), r) {
			return invalid()
		}
		values, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(values) != 3 || len(values["tenantId"]) != 1 || len(values["resourceId"]) != 1 || len(values["workId"]) != 1 {
			return invalid()
		}
		in := &v1.GetCommitWorkRequest{TenantId: values.Get("tenantId"), ResourceId: values.Get("resourceId"), WorkId: values.Get("workId")}
		khttp.SetOperation(ctx, v1.OperationWorkServiceGetCommitWork)
		h := ctx.Middleware(func(ctx context.Context, value any) (any, error) {
			request, ok := value.(*v1.GetCommitWorkRequest)
			if !ok || request == nil || request.TenantId != values.Get("tenantId") || request.ResourceId != values.Get("resourceId") || request.WorkId != values.Get("workId") {
				return nil, invalid()
			}
			return service.get(ctx, request)
		})
		out, err := h(ctx, in)
		if err != nil {
			return err
		}
		reply, ok := out.(*v1.GetCommitWorkResponse)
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

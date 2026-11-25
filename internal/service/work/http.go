package work

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/protobuf/proto"
	v1 "switchyard/api/switchyard/v1"
)

// RegisterHTTP is the supported HTTP binding; it checks the raw query before
// generated binding could ignore duplicate, aliased or unknown parameters.
// Authentication, TLS and other deployment boundaries remain the caller's.
func RegisterHTTP(server *khttp.Server, service *Service) error {
	if server == nil || service == nil || nilValue(service.auth) || nilValue(service.query) {
		return fmt.Errorf("configured HTTP server and work service are required")
	}
	registerWorkRead(server, "/v1/commit-work", v1.OperationWorkServiceGetCommitWork, service.get)
	registerWorkRead(server, "/v1/commit-work/artifact", v1.OperationWorkServiceGetCommitWorkArtifact, service.getArtifact)
	return nil
}

func registerWorkRead[Response proto.Message](server *khttp.Server, path, operation string,
	read func(context.Context, *v1.GetCommitWorkRequest) (Response, error),
) {
	server.Route("/").GET(path, func(ctx khttp.Context) error {
		ctx.Response().Header().Set("Cache-Control", "no-store")
		r := ctx.Request()
		if r == nil || r.URL == nil || len(r.URL.RawQuery) > 10*1024 || !noBody(ctx.Response(), r) {
			return invalid()
		}
		values, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(values) != 3 || len(values["tenantId"]) != 1 || len(values["resourceId"]) != 1 || len(values["workId"]) != 1 {
			return invalid()
		}
		in := &v1.GetCommitWorkRequest{TenantId: values.Get("tenantId"), ResourceId: values.Get("resourceId"), WorkId: values.Get("workId")}
		khttp.SetOperation(ctx, operation)
		h := ctx.Middleware(func(ctx context.Context, value any) (any, error) {
			request, ok := value.(*v1.GetCommitWorkRequest)
			if !ok || request == nil || request.TenantId != values.Get("tenantId") || request.ResourceId != values.Get("resourceId") || request.WorkId != values.Get("workId") {
				return nil, invalid()
			}
			return read(ctx, request)
		})
		out, err := h(ctx, in)
		if err != nil {
			return err
		}
		reply, ok := out.(Response)
		if !ok || nilValue(reply) {
			return unavailable()
		}
		return ctx.Result(http.StatusOK, reply)
	})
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

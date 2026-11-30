package inventory

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	"github.com/go-kratos/kratos/v2/transport"
	khttp "github.com/go-kratos/kratos/v2/transport/http"

	v1 "switchyard/api/switchyard/v1"
)

// RegisterHTTP registers the sole HTTP adapter for Service. It validates raw
// query parameters before Kratos's generated decoder can ignore unknown keys
// or return unsanitized binding errors. The Service does not implement the
// generated HTTP server interface, preventing direct generated registration.
// The generated HTTP client remains compatible with this route.
func RegisterHTTP(server *khttp.Server, service *Service) error {
	if server == nil || !service.configured() {
		return fmt.Errorf("configured HTTP server and inventory service are required")
	}
	registerObservationHTTP(server, service)
	registerCatalogHTTP(server, service)
	server.Route("/").GET("/v1/ingress-subject", func(ctx khttp.Context) error {
		ctx.Response().Header().Set("Cache-Control", "no-store")
		request := ctx.Request()
		if request == nil || request.URL == nil || len(request.URL.RawQuery) > 8*1024 || !noRequestBody(ctx.Response(), request) {
			return kerrors.BadRequest("INVALID_REQUEST", "A valid tenant and subject are required")
		}
		values, err := url.ParseQuery(request.URL.RawQuery)
		if err != nil || len(values) != 2 || len(values["tenantId"]) != 1 || len(values["subjectId"]) != 1 || strings.TrimSpace(values.Get("tenantId")) == "" || strings.TrimSpace(values.Get("subjectId")) == "" {
			return kerrors.BadRequest("INVALID_REQUEST", "A valid tenant and subject are required")
		}
		in := &v1.GetIngressSubjectRequest{TenantId: values.Get("tenantId"), SubjectId: values.Get("subjectId")}
		khttp.SetOperation(ctx, v1.OperationInventoryServiceGetIngressSubject)
		h := ctx.Middleware(func(ctx context.Context, request any) (any, error) {
			input, ok := request.(*v1.GetIngressSubjectRequest)
			if !ok || input == nil {
				return nil, kerrors.BadRequest("INVALID_REQUEST", "A valid tenant and subject are required")
			}
			return service.getIngressSubject(context.WithValue(ctx, validatedRequestKey{}, requestFromHTTP(ctx)), input)
		})
		out, err := h(ctx, in)
		if err != nil {
			return err
		}
		reply, ok := out.(*v1.GetIngressSubjectResponse)
		if !ok || reply == nil {
			return kerrors.InternalServer("INVENTORY_INCONSISTENT", "Inventory data is inconsistent")
		}
		return ctx.Result(http.StatusOK, reply)
	})
	return nil
}

// validTransportQuery additionally checks the original Kratos HTTP request
// inside the service. In-process and gRPC calls have no HTTP query and use
// protobuf validation.
func validTransportQuery(ctx context.Context, req *v1.GetIngressSubjectRequest) bool {
	tr, present := transport.FromServerContext(ctx)
	if !present {
		return true
	}
	if tr.Kind() == transport.KindGRPC {
		return true
	}
	if tr.Kind() != transport.KindHTTP {
		return false
	}
	request, ok := khttp.RequestFromServerContext(ctx)
	if !ok || request == nil || request.URL == nil || request.Method != http.MethodGet || ctx.Value(validatedRequestKey{}) != request {
		return false
	}
	values, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil || len(values) != 2 || len(values["tenantId"]) != 1 || len(values["subjectId"]) != 1 {
		return false
	}
	return values.Get("tenantId") == req.GetTenantId() && values.Get("subjectId") == req.GetSubjectId()
}

type validatedRequestKey struct{}

func requestFromHTTP(ctx context.Context) *http.Request {
	request, _ := khttp.RequestFromServerContext(ctx)
	return request
}

// Only an empty GET body is supported. HTTP/2 may expose an empty stream as a
// non-NoBody reader with unknown length; probe at most one byte with a read
// deadline. Reject if the response writer cannot enforce a deadline.
func noRequestBody(writer http.ResponseWriter, request *http.Request) bool {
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
	if contextDeadline, ok := request.Context().Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	controller := http.NewResponseController(writer)
	if err := controller.SetReadDeadline(deadline); err != nil {
		return false
	}
	defer func() { _ = controller.SetReadDeadline(time.Time{}) }()
	var probe [1]byte
	n, err := request.Body.Read(probe[:])
	return n == 0 && err == io.EOF
}

package binding

import (
	"context"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"time"

	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/service/browserwrite"
)

// NewHTTPHandler owns its strict decoders and guards both write operations.
// Generated unguarded registration is never used by the production assembly.
func NewHTTPHandler(origin string, service *Service) (http.Handler, error) {
	if service == nil || nilValue(service.auth) || nilValue(service.operations) || service.slots == nil {
		return nil, fmt.Errorf("configured binding service is required")
	}
	server := khttp.NewServer(khttp.Timeout(15 * time.Second))
	server.Route("/").POST("/v1/role-bindings:batchGet", func(ctx khttp.Context) error {
		request := &v1.BatchGetRoleBindingsRequest{}
		if !readBody(ctx, request) {
			return invalid()
		}
		return invokeHTTP(ctx, request, v1.OperationRoleBindingServiceBatchGetRoleBindings, func(ctx context.Context, message proto.Message) (proto.Message, error) {
			return service.batchGet(ctx, message.(*v1.BatchGetRoleBindingsRequest))
		})
	})
	server.Route("/").GET("/v1/role-binding", func(ctx khttp.Context) error {
		r := ctx.Request()
		if r == nil || r.URL == nil || len(r.URL.RawQuery) > 8<<10 || !noBody(ctx.Response(), r) {
			return invalid()
		}
		values, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(values) != 4 {
			return invalid()
		}
		for _, key := range []string{"tenantId", "nodeId", "ingressPointId", "subjectId"} {
			if len(values[key]) != 1 {
				return invalid()
			}
		}
		request := &v1.GetRoleBindingRequest{TenantId: values.Get("tenantId"), NodeId: values.Get("nodeId"), IngressPointId: values.Get("ingressPointId"), SubjectId: values.Get("subjectId")}
		return invokeHTTP(ctx, request, v1.OperationRoleBindingServiceGetRoleBinding, func(ctx context.Context, message proto.Message) (proto.Message, error) {
			return service.get(ctx, message.(*v1.GetRoleBindingRequest))
		})
	})
	server.Route("/").POST("/v1/role-binding:preview", func(ctx khttp.Context) error {
		request := &v1.PreviewRoleBindingRequest{}
		if !readBody(ctx, request) {
			return invalid()
		}
		return invokeHTTP(ctx, request, v1.OperationRoleBindingServicePreviewRoleBinding, func(ctx context.Context, message proto.Message) (proto.Message, error) {
			return service.preview(ctx, message.(*v1.PreviewRoleBindingRequest))
		})
	})
	server.Route("/").POST("/v1/role-binding:submit", func(ctx khttp.Context) error {
		request := &v1.SubmitRoleBindingRequest{}
		if !readBody(ctx, request) {
			return invalid()
		}
		return invokeHTTP(ctx, request, v1.OperationRoleBindingServiceSubmitRoleBinding, func(ctx context.Context, message proto.Message) (proto.Message, error) {
			return service.submit(ctx, message.(*v1.SubmitRoleBindingRequest))
		})
	})
	guard, err := browserwrite.NewRestricted(origin, server)
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodGet && r.URL != nil && r.URL.Path == "/v1/role-binding" {
			server.ServeHTTP(w, r)
			return
		}
		guard.ServeHTTP(w, r)
	}), nil
}

func readBody(ctx khttp.Context, message proto.Message) bool {
	r := ctx.Request()
	if r == nil || r.URL == nil || r.URL.RawQuery != "" || r.URL.ForceQuery || r.Body == nil || r.ContentLength > MaxRequestBytes || r.Header.Get("Content-Encoding") != "" {
		return false
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return false
	}
	deadline := time.Now().Add(5 * time.Second)
	if d, ok := r.Context().Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	controller := http.NewResponseController(ctx.Response())
	if controller.SetReadDeadline(deadline) != nil {
		return false
	}
	defer func() { _ = controller.SetReadDeadline(time.Time{}) }()
	raw, err := io.ReadAll(io.LimitReader(r.Body, MaxRequestBytes+1))
	if err != nil || !validJSON(raw, message) {
		return false
	}
	return (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(raw, message) == nil
}

func invokeHTTP(ctx khttp.Context, request proto.Message, operation string, invoke func(context.Context, proto.Message) (proto.Message, error)) error {
	khttp.SetOperation(ctx, operation)
	handler := ctx.Middleware(func(ctx context.Context, value any) (any, error) {
		message, ok := value.(proto.Message)
		if !ok || message == nil {
			return nil, invalid()
		}
		return invoke(ctx, message)
	})
	out, err := handler(ctx, request)
	if err != nil {
		return err
	}
	response, ok := out.(proto.Message)
	if !ok || response == nil {
		return unavailable("OUTCOME_UNKNOWN")
	}
	raw, err := (protojson.MarshalOptions{EmitDefaultValues: true}).Marshal(response)
	if err != nil || len(raw) > MaxResponseBytes {
		return unavailable("RESPONSE_UNAVAILABLE")
	}
	ctx.Response().Header().Set("Content-Type", "application/json")
	n, err := ctx.Response().Write(raw)
	if err != nil {
		return err
	}
	if n != len(raw) {
		return io.ErrShortWrite
	}
	return nil
}

func noBody(writer http.ResponseWriter, request *http.Request) bool {
	if request.ContentLength > 0 || request.ContentLength < -1 || len(request.TransferEncoding) != 0 {
		return false
	}
	if request.Body == nil || request.Body == http.NoBody {
		return request.ContentLength == 0
	}
	if request.ProtoMajor != 2 {
		return false
	}
	deadline := time.Now().Add(time.Second)
	if d, ok := request.Context().Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	control := http.NewResponseController(writer)
	if control.SetReadDeadline(deadline) != nil {
		return false
	}
	defer func() { _ = control.SetReadDeadline(time.Time{}) }()
	var probe [1]byte
	n, err := request.Body.Read(probe[:])
	return n == 0 && err == io.EOF
}

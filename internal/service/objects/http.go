package objects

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
		return nil, fmt.Errorf("configured object library service is required")
	}
	server := khttp.NewServer(khttp.Timeout(15 * time.Second))
	server.Route("/").GET("/v1/object-library/sources", func(ctx khttp.Context) error {
		r := ctx.Request()
		if r == nil || r.URL == nil || len(r.URL.RawQuery) > 8<<10 || !noBody(ctx.Response(), r) {
			return invalid()
		}
		values, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(values) != 2 || len(values["tenantId"]) != 1 || len(values["libraryId"]) != 1 {
			return invalid()
		}
		request := &v1.GetObjectLibrarySourcesRequest{TenantId: values.Get("tenantId"), LibraryId: values.Get("libraryId")}
		return invokeHTTP(ctx, request, v1.OperationObjectLibraryServiceGetObjectLibrarySources, func(ctx context.Context, message proto.Message) (proto.Message, error) {
			return service.sources(ctx, message.(*v1.GetObjectLibrarySourcesRequest))
		})
	})
	server.Route("/").GET("/v1/object-library", func(ctx khttp.Context) error {
		r := ctx.Request()
		if r == nil || r.URL == nil || len(r.URL.RawQuery) > 8<<10 || !noBody(ctx.Response(), r) {
			return invalid()
		}
		values, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(values) != 2 {
			return invalid()
		}
		for _, key := range []string{"tenantId", "libraryId"} {
			if len(values[key]) != 1 {
				return invalid()
			}
		}
		request := &v1.GetObjectLibraryRequest{TenantId: values.Get("tenantId"), LibraryId: values.Get("libraryId")}
		return invokeHTTP(ctx, request, v1.OperationObjectLibraryServiceGetObjectLibrary, func(ctx context.Context, message proto.Message) (proto.Message, error) {
			return service.get(ctx, message.(*v1.GetObjectLibraryRequest))
		})
	})
	server.Route("/").POST("/v1/object-library:preview", func(ctx khttp.Context) error {
		request := &v1.PreviewObjectLibraryRequest{}
		if !readBody(ctx, request) {
			return invalid()
		}
		return invokeHTTP(ctx, request, v1.OperationObjectLibraryServicePreviewObjectLibrary, func(ctx context.Context, message proto.Message) (proto.Message, error) {
			return service.preview(ctx, message.(*v1.PreviewObjectLibraryRequest))
		})
	})
	server.Route("/").POST("/v1/object-library:submit", func(ctx khttp.Context) error {
		request := &v1.SubmitObjectLibraryRequest{}
		if !readBody(ctx, request) {
			return invalid()
		}
		return invokeHTTP(ctx, request, v1.OperationObjectLibraryServiceSubmitObjectLibrary, func(ctx context.Context, message proto.Message) (proto.Message, error) {
			return service.submit(ctx, message.(*v1.SubmitObjectLibraryRequest))
		})
	})
	guard, err := browserwrite.NewRestricted(origin, server)
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodGet && r.URL != nil && (r.URL.Path == "/v1/object-library" || r.URL.Path == "/v1/object-library/sources") {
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

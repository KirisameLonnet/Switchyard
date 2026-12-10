package egresshealth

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
	"switchyard/internal/service/strictmessage"
)

const MaxRequestBytes = 64 << 10

var messageLimits = strictmessage.Limits{MaxBytes: MaxRequestBytes, MaxDepth: 8, MaxList: 2}

func validJSON(raw []byte, message proto.Message) bool {
	return strictmessage.ValidJSON(raw, message, messageLimits)
}

// NewHTTPHandler owns its strict decoders and guards all three write
// operations. Generated unguarded registration is never used by the production
// assembly, so a cross-origin write cannot be smuggled through.
func NewHTTPHandler(origin string, service *Service) (http.Handler, error) {
	if service == nil || nilValue(service.auth) || nilValue(service.operations) {
		return nil, fmt.Errorf("configured egress health service is required")
	}
	server := khttp.NewServer(khttp.Timeout(15 * time.Second))
	server.Route("/").GET("/v1/egress-health", func(ctx khttp.Context) error {
		r := ctx.Request()
		if r == nil || r.URL == nil || len(r.URL.RawQuery) > 2<<10 || !noBody(ctx.Response(), r) {
			return invalid()
		}
		values, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(values) != 1 || len(values["tenantId"]) != 1 {
			return invalid()
		}
		request := &v1.ListEgressHealthRequest{TenantId: values.Get("tenantId")}
		return invokeHTTP(ctx, request, v1.OperationEgressHealthServiceListEgressHealth, func(ctx context.Context, message proto.Message) (proto.Message, error) {
			return service.ListEgressHealth(ctx, message.(*v1.ListEgressHealthRequest))
		})
	})
	for path, constructor := range map[string]func() proto.Message{
		"/v1/egress-health:pin":     func() proto.Message { return &v1.PinEgressHealthRequest{} },
		"/v1/egress-health:release": func() proto.Message { return &v1.ReleaseEgressHealthRequest{} },
		"/v1/egress-health:limit":   func() proto.Message { return &v1.LimitEgressHealthRequest{} },
	} {
		path, constructor := path, constructor
		server.Route("/").POST(path, func(ctx khttp.Context) error {
			request := constructor()
			if !readBody(ctx, request) {
				return invalid()
			}
			operation := map[string]string{
				"/v1/egress-health:pin":     v1.OperationEgressHealthServicePinEgressHealth,
				"/v1/egress-health:release": v1.OperationEgressHealthServiceReleaseEgressHealth,
				"/v1/egress-health:limit":   v1.OperationEgressHealthServiceLimitEgressHealth,
			}[path]
			return invokeHTTP(ctx, request, operation, func(ctx context.Context, message proto.Message) (proto.Message, error) {
				switch value := message.(type) {
				case *v1.PinEgressHealthRequest:
					return service.PinEgressHealth(ctx, value)
				case *v1.ReleaseEgressHealthRequest:
					return service.ReleaseEgressHealth(ctx, value)
				case *v1.LimitEgressHealthRequest:
					return service.LimitEgressHealth(ctx, value)
				}
				return nil, invalid()
			})
		})
	}
	guard, err := browserwrite.NewRestricted(origin, server)
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodGet && r.URL != nil && r.URL.Path == "/v1/egress-health" {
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
	response := http.NewResponseController(ctx.Response())
	if response.SetReadDeadline(deadline) != nil {
		return false
	}
	defer func() { _ = response.SetReadDeadline(time.Time{}) }()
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
	var probe [1]byte
	n, _ := io.ReadFull(request.Body, probe[:])
	return n == 0
}

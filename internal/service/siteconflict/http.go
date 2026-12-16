package siteconflict

import (
	"context"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"time"

	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/service/browserwrite"
	"switchyard/internal/service/strictmessage"
)

// MaxRequestBytes admits a rewrite of one key up to its content limit.
const MaxRequestBytes = 1<<20 + 16<<10

var messageLimits = strictmessage.Limits{MaxBytes: MaxRequestBytes, MaxDepth: 4, MaxList: 2}

// HTTPPaths are the routes the handler serves.
var HTTPPaths = []string{"/v1/site-replication/status", "/v1/site-replication/conflicts",
	"/v1/site-replication/conflict", "/v1/site-replication/conflict:resolve"}

// NewHTTPHandler owns its strict decoders and guards the write route, as the
// other console write services do; generated unguarded registration is not used.
func NewHTTPHandler(origin string, service *Service) (http.Handler, error) {
	if service == nil || nilValue(service.auth) || service.manager == nil {
		return nil, fmt.Errorf("configured site conflict service is required")
	}
	server := khttp.NewServer(khttp.Timeout(15 * time.Second))
	route := server.Route("/")
	get := func(path, operation string, allowed []string, build func(url.Values) proto.Message, call func(context.Context, proto.Message) (proto.Message, error)) {
		route.GET(path, func(ctx khttp.Context) error {
			r := ctx.Request()
			if r == nil || r.URL == nil || len(r.URL.RawQuery) > 4<<10 || !noBody(r) {
				return invalid()
			}
			values, err := url.ParseQuery(r.URL.RawQuery)
			if err != nil {
				return invalid()
			}
			for name, list := range values {
				if len(list) != 1 || !contains(allowed, name) {
					return invalid()
				}
			}
			return invokeHTTP(ctx, build(values), operation, call)
		})
	}
	get("/v1/site-replication/status", v1.OperationSiteConflictServiceGetSiteReplicationStatus, nil,
		func(url.Values) proto.Message { return &v1.GetSiteReplicationStatusRequest{} },
		func(ctx context.Context, m proto.Message) (proto.Message, error) {
			return service.GetSiteReplicationStatus(ctx, m.(*v1.GetSiteReplicationStatusRequest))
		})
	get("/v1/site-replication/conflicts", v1.OperationSiteConflictServiceListSiteConflicts, []string{"tenantId", "pageSize", "pageToken"},
		func(q url.Values) proto.Message {
			size, _ := strconv.ParseUint(q.Get("pageSize"), 10, 32)
			return &v1.ListSiteConflictsRequest{TenantId: q.Get("tenantId"), PageSize: uint32(size), PageToken: q.Get("pageToken")}
		},
		func(ctx context.Context, m proto.Message) (proto.Message, error) {
			return service.ListSiteConflicts(ctx, m.(*v1.ListSiteConflictsRequest))
		})
	get("/v1/site-replication/conflict", v1.OperationSiteConflictServiceGetSiteConflict, []string{"tenantId", "groupId"},
		func(q url.Values) proto.Message {
			return &v1.GetSiteConflictRequest{TenantId: q.Get("tenantId"), GroupId: q.Get("groupId")}
		},
		func(ctx context.Context, m proto.Message) (proto.Message, error) {
			return service.GetSiteConflict(ctx, m.(*v1.GetSiteConflictRequest))
		})
	route.POST("/v1/site-replication/conflict:resolve", func(ctx khttp.Context) error {
		request := &v1.ResolveSiteConflictRequest{}
		if !readBody(ctx, request) {
			return invalid()
		}
		return invokeHTTP(ctx, request, v1.OperationSiteConflictServiceResolveSiteConflict, func(ctx context.Context, m proto.Message) (proto.Message, error) {
			return service.ResolveSiteConflict(ctx, m.(*v1.ResolveSiteConflictRequest))
		})
	})
	guard, err := browserwrite.NewRestricted(origin, server)
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodGet {
			server.ServeHTTP(w, r)
			return
		}
		guard.ServeHTTP(w, r)
	}), nil
}

func contains(list []string, name string) bool {
	for _, item := range list {
		if item == name {
			return true
		}
	}
	return false
}

func noBody(r *http.Request) bool {
	if r.ContentLength > 0 || r.ContentLength < -1 || len(r.TransferEncoding) != 0 {
		return false
	}
	if r.Body == nil || r.Body == http.NoBody {
		return r.ContentLength == 0
	}
	var probe [1]byte
	n, _ := io.ReadFull(r.Body, probe[:])
	return n == 0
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
	if err != nil || !strictmessage.ValidJSON(raw, message, messageLimits) {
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

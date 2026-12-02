package audit

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	khttp "github.com/go-kratos/kratos/v2/transport/http"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/controller"
)

func RegisterHTTP(server *khttp.Server, service *Service) error {
	if server == nil || service == nil {
		return controller.ErrServiceNotConfigured
	}
	route := server.Route("/")
	route.GET("/v1/audit/events", func(ctx khttp.Context) error {
		values, err := auditQuery(ctx, "pageSize", "pageToken", "subjectId", "nodeId", "policyResourceId", "actorId", "from", "to", "result")
		if err != nil {
			return err
		}
		var size uint64
		if values.Has("pageSize") {
			size, err = strconv.ParseUint(values.Get("pageSize"), 10, 32)
			if err != nil {
				return invalid()
			}
		}
		in := &v1.ListAuditEventsRequest{TenantId: values.Get("tenantId"), ResourceId: values.Get("resourceId"), PageSize: uint32(size), PageToken: values.Get("pageToken")}
		in.SubjectId, in.NodeId, in.PolicyResourceId = values.Get("subjectId"), values.Get("nodeId"), values.Get("policyResourceId")
		in.ActorId, in.From, in.To = values.Get("actorId"), values.Get("from"), values.Get("to")
		if values.Has("result") {
			result, known := v1.AuditResult_value[values.Get("result")]
			if !known || result == 0 {
				return invalid()
			}
			in.Result = v1.AuditResult(result)
		}
		khttp.SetOperation(ctx, v1.OperationAuditServiceListAuditEvents)
		result, err := ctx.Middleware(func(ctx context.Context, request any) (any, error) {
			return service.ListAuditEvents(ctx, request.(*v1.ListAuditEventsRequest))
		})(ctx, in)
		if err != nil {
			return err
		}
		return ctx.Result(http.StatusOK, result)
	})
	route.GET("/v1/audit/event", func(ctx khttp.Context) error {
		values, err := auditQuery(ctx, "eventId")
		if err != nil {
			return err
		}
		in := &v1.GetAuditEventRequest{TenantId: values.Get("tenantId"), ResourceId: values.Get("resourceId"), EventId: values.Get("eventId")}
		khttp.SetOperation(ctx, v1.OperationAuditServiceGetAuditEvent)
		result, err := ctx.Middleware(func(ctx context.Context, request any) (any, error) {
			return service.GetAuditEvent(ctx, request.(*v1.GetAuditEventRequest))
		})(ctx, in)
		if err != nil {
			return err
		}
		return ctx.Result(http.StatusOK, result)
	})
	return nil
}

func auditQuery(ctx khttp.Context, fields ...string) (url.Values, error) {
	ctx.Response().Header().Set("Cache-Control", "no-store")
	r := ctx.Request()
	if r == nil || r.URL == nil || len(r.URL.RawQuery) > 8<<10 || !emptyBody(ctx.Response(), r) {
		return nil, invalid()
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, invalid()
	}
	allowed := map[string]bool{"tenantId": true, "resourceId": true}
	for _, field := range fields {
		allowed[field] = true
	}
	for key, entries := range values {
		if !allowed[key] || len(entries) != 1 {
			return nil, invalid()
		}
	}
	return values, nil
}

func emptyBody(w http.ResponseWriter, r *http.Request) bool {
	if r.ContentLength > 0 || r.ContentLength < -1 || len(r.TransferEncoding) != 0 {
		return false
	}
	if r.Body == nil || r.Body == http.NoBody {
		return r.ContentLength == 0
	}
	if r.ProtoMajor != 2 {
		return false
	}
	control := http.NewResponseController(w)
	deadline := time.Now().Add(time.Second)
	if current, ok := r.Context().Deadline(); ok && current.Before(deadline) {
		deadline = current
	}
	if control.SetReadDeadline(deadline) != nil {
		return false
	}
	defer func() { _ = control.SetReadDeadline(time.Time{}) }()
	var probe [1]byte
	n, err := r.Body.Read(probe[:])
	return n == 0 && err == io.EOF
}

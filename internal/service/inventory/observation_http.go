package inventory

import (
	"context"
	"net/http"
	"net/url"
	"strconv"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	"github.com/go-kratos/kratos/v2/transport"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/protobuf/proto"

	v1 "switchyard/api/switchyard/v1"
)

func parseObservationQuery(values url.Values) (*v1.GetInventoryObservationRequest, bool) {
	allowed := map[string]bool{"tenantId": true, "nodeId": true, "namespaceId": true, "ingressPointId": true, "sourceKind": true, "sourceKey": true, "pageSize": true, "pageToken": true}
	for key, items := range values {
		if !allowed[key] || len(items) != 1 {
			return nil, false
		}
	}
	for _, name := range []string{"tenantId", "nodeId", "namespaceId", "ingressPointId", "sourceKind", "sourceKey"} {
		if len(values[name]) != 1 || values.Get(name) == "" {
			return nil, false
		}
	}
	kind, known := v1.InventorySourceKind_value[values.Get("sourceKind")]
	if !known || kind == 0 {
		return nil, false
	}
	var size uint64
	if raw, ok := values["pageSize"]; ok {
		parsed, err := strconv.ParseUint(raw[0], 10, 32)
		if err != nil || strconv.FormatUint(parsed, 10) != raw[0] {
			return nil, false
		}
		size = parsed
	}
	return &v1.GetInventoryObservationRequest{TenantId: values.Get("tenantId"), NodeId: values.Get("nodeId"), NamespaceId: values.Get("namespaceId"),
		IngressPointId: values.Get("ingressPointId"), SourceKind: v1.InventorySourceKind(kind), SourceKey: values.Get("sourceKey"), PageSize: uint32(size), PageToken: values.Get("pageToken")}, true
}

func registerObservationHTTP(server *khttp.Server, service *Service) {
	server.Route("/").GET("/v1/inventory/observation", func(ctx khttp.Context) error {
		ctx.Response().Header().Set("Cache-Control", "no-store")
		r := ctx.Request()
		if r == nil || r.URL == nil || len(r.URL.RawQuery) > 8<<10 || !noRequestBody(ctx.Response(), r) {
			return invalidObservationQuery()
		}
		values, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil {
			return invalidObservationQuery()
		}
		request, valid := parseObservationQuery(values)
		if !valid {
			return invalidObservationQuery()
		}
		khttp.SetOperation(ctx, v1.OperationInventoryServiceGetInventoryObservation)
		handler := ctx.Middleware(func(ctx context.Context, input any) (any, error) {
			req, ok := input.(*v1.GetInventoryObservationRequest)
			if !ok || req == nil {
				return nil, invalidObservationQuery()
			}
			return service.getInventoryObservation(context.WithValue(ctx, validatedRequestKey{}, requestFromHTTP(ctx)), req)
		})
		out, err := handler(ctx, request)
		if err != nil {
			return err
		}
		response, ok := out.(*v1.GetInventoryObservationResponse)
		if !ok || response == nil {
			return kerrors.InternalServer("INVENTORY_INCONSISTENT", "Inventory data is inconsistent")
		}
		return ctx.Result(http.StatusOK, response)
	})
}

func invalidObservationQuery() error {
	return kerrors.BadRequest("INVALID_REQUEST", "A valid node inventory scope and page are required")
}

func validObservationTransport(ctx context.Context, req *v1.GetInventoryObservationRequest) bool {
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
	r, ok := khttp.RequestFromServerContext(ctx)
	if !ok || r == nil || r.URL == nil || r.Method != http.MethodGet || ctx.Value(validatedRequestKey{}) != r {
		return false
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return false
	}
	original, valid := parseObservationQuery(values)
	return valid && proto.Equal(original, req)
}

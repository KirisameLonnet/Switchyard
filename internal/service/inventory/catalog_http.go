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

func parseCatalogQuery(values url.Values) (*v1.ListInventoryRequest, bool) {
	allowed := map[string]bool{"tenantId": true, "kind": true, "nodeId": true, "namespaceId": true, "ingressPointId": true, "resourceId": true, "pageSize": true, "pageToken": true, "search": true}
	for key, items := range values {
		if !allowed[key] || len(items) != 1 || items[0] == "" {
			return nil, false
		}
	}
	kind, known := v1.InventoryCatalogKind_value[values.Get("kind")]
	if !known || kind == 0 {
		return nil, false
	}
	request := &v1.ListInventoryRequest{TenantId: values.Get("tenantId"), Kind: v1.InventoryCatalogKind(kind), NodeId: values.Get("nodeId"), NamespaceId: values.Get("namespaceId"), IngressPointId: values.Get("ingressPointId"), ResourceId: values.Get("resourceId"), PageToken: values.Get("pageToken"), Search: values.Get("search")}
	if raw, ok := values["pageSize"]; ok {
		size, err := strconv.ParseUint(raw[0], 10, 32)
		if err != nil || strconv.FormatUint(size, 10) != raw[0] {
			return nil, false
		}
		request.PageSize = uint32(size)
	}
	return request, catalogQueryRequest(request).Valid()
}

func invalidCatalogQuery() error {
	return kerrors.BadRequest("INVALID_REQUEST", "A valid inventory category, exact scope and page are required")
}

func registerCatalogHTTP(server *khttp.Server, service *Service) {
	server.Route("/").GET("/v1/inventory", func(ctx khttp.Context) error {
		ctx.Response().Header().Set("Cache-Control", "no-store")
		r := ctx.Request()
		if r == nil || r.URL == nil || len(r.URL.RawQuery) > 8<<10 || !noRequestBody(ctx.Response(), r) {
			return invalidCatalogQuery()
		}
		values, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil {
			return invalidCatalogQuery()
		}
		request, valid := parseCatalogQuery(values)
		if !valid {
			return invalidCatalogQuery()
		}
		khttp.SetOperation(ctx, v1.OperationInventoryServiceListInventory)
		handler := ctx.Middleware(func(ctx context.Context, input any) (any, error) {
			req, ok := input.(*v1.ListInventoryRequest)
			if !ok || req == nil {
				return nil, invalidCatalogQuery()
			}
			return service.listInventory(context.WithValue(ctx, validatedRequestKey{}, requestFromHTTP(ctx)), req)
		})
		out, err := handler(ctx, request)
		if err != nil {
			return err
		}
		response, ok := out.(*v1.ListInventoryResponse)
		if !ok || response == nil {
			return kerrors.InternalServer("INVENTORY_INCONSISTENT", "Inventory data is inconsistent")
		}
		return ctx.Result(http.StatusOK, response)
	})
}

func validCatalogTransport(ctx context.Context, req *v1.ListInventoryRequest) bool {
	tr, present := transport.FromServerContext(ctx)
	if !present || tr.Kind() == transport.KindGRPC {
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
	original, valid := parseCatalogQuery(values)
	return valid && proto.Equal(original, req)
}

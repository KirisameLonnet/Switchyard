package console

import (
	"net/http"
	"net/url"

	khttp "github.com/go-kratos/kratos/v2/transport/http"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/controller"
)

func RegisterHTTP(server *khttp.Server, service *Service) error {
	if server == nil || service == nil {
		return controller.ErrServiceNotConfigured
	}
	route := server.Route("/")
	route.GET("/v1/console/tenants", func(ctx khttp.Context) error {
		if _, err := query(ctx, false); err != nil {
			return err
		}
		khttp.SetOperation(ctx, v1.OperationConsoleDirectoryServiceListConsoleTenants)
		out, err := service.ListConsoleTenants(ctx, &v1.ListConsoleTenantsRequest{})
		if err != nil {
			return err
		}
		return ctx.Result(http.StatusOK, out)
	})
	route.GET("/v1/console/resources", func(ctx khttp.Context) error {
		values, err := query(ctx, true)
		if err != nil {
			return err
		}
		khttp.SetOperation(ctx, v1.OperationConsoleDirectoryServiceListConsoleResources)
		out, err := service.ListConsoleResources(ctx, &v1.ListConsoleResourcesRequest{TenantId: values.Get("tenantId")})
		if err != nil {
			return err
		}
		return ctx.Result(http.StatusOK, out)
	})
	return nil
}
func query(ctx khttp.Context, tenant bool) (url.Values, error) {
	ctx.Response().Header().Set("Cache-Control", "no-store")
	r := ctx.Request()
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.URL.RawQuery) > 4096 {
		return nil, invalid()
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, invalid()
	}
	for key, entries := range values {
		if !tenant || key != "tenantId" || len(entries) != 1 {
			return nil, invalid()
		}
	}
	return values, nil
}

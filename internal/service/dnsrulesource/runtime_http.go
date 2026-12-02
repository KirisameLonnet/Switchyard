package dnsrulesource

import (
	"net/http"
	"net/url"
	"strconv"
	"time"

	khttp "github.com/go-kratos/kratos/v2/transport/http"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/controller"
)

const (
	RuntimePath   = "/v1/dns-runtime"
	ResolversPath = "/v1/dns-resolvers"
)

func NewRuntimeHTTPHandler(service *Service) (http.Handler, error) {
	if service == nil || service.auth == nil || service.authorize == nil || service.store == nil {
		return nil, controller.ErrServiceNotConfigured
	}
	server := khttp.NewServer(khttp.Timeout(20 * time.Second))
	server.Route("/").GET(RuntimePath, func(ctx khttp.Context) error {
		in, ok := readRuntimeQuery(ctx.Request())
		if !ok {
			return invalidRuntimeRequest()
		}
		khttp.SetOperation(ctx, v1.OperationDnsRuntimeServiceGetDnsRuntime)
		result, err := service.GetDnsRuntime(ctx, in)
		return writeHTTP(ctx, result, err)
	})
	server.Route("/").GET(ResolversPath, func(ctx khttp.Context) error {
		in, ok := readResolversQuery(ctx.Request())
		if !ok {
			return invalidRuntimeRequest()
		}
		khttp.SetOperation(ctx, v1.OperationDnsRuntimeServiceListDnsResolvers)
		result, err := service.ListDnsResolvers(ctx, in)
		return writeHTTP(ctx, result, err)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		server.ServeHTTP(w, r)
	}), nil
}

func readResolversQuery(r *http.Request) (*v1.ListDnsResolversRequest, bool) {
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.URL.RawQuery) > 4096 {
		return nil, false
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(query) != 6 {
		return nil, false
	}
	for _, key := range []string{"tenantId", "nodeId", "namespaceId", "ingressPointId", "sourceKind", "sourceKey"} {
		if len(query[key]) != 1 {
			return nil, false
		}
	}
	kind, known := v1.InventorySourceKind_value[query.Get("sourceKind")]
	if !known {
		return nil, false
	}
	return &v1.ListDnsResolversRequest{TenantId: query.Get("tenantId"), NodeId: query.Get("nodeId"), NamespaceId: query.Get("namespaceId"),
		IngressPointId: query.Get("ingressPointId"), SourceKind: v1.InventorySourceKind(kind), SourceKey: query.Get("sourceKey")}, true
}

func readRuntimeQuery(r *http.Request) (*v1.GetDnsRuntimeRequest, bool) {
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.URL.RawQuery) > 8192 {
		return nil, false
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, false
	}
	for _, key := range []string{"tenantId", "libraryId", "groupId", "revision", "sha256", "nodeId", "namespaceId", "ingressPointId", "sourceKind", "sourceKey"} {
		if len(query[key]) != 1 {
			return nil, false
		}
	}
	revision, err := strconv.ParseUint(query.Get("revision"), 10, 64)
	kind, known := v1.InventorySourceKind_value[query.Get("sourceKind")]
	if err != nil || !known {
		return nil, false
	}
	out := &v1.GetDnsRuntimeRequest{TenantId: query.Get("tenantId"), LibraryId: query.Get("libraryId"), GroupId: query.Get("groupId"), Revision: revision,
		Sha256: query.Get("sha256"), NodeId: query.Get("nodeId"), NamespaceId: query.Get("namespaceId"), IngressPointId: query.Get("ingressPointId"),
		SourceKind: v1.InventorySourceKind(kind), SourceKey: query.Get("sourceKey")}
	keyCount := 10
	for key, target := range map[string]**string{"name": &out.Name, "resolverId": &out.ResolverId} {
		if value, present := query[key]; present {
			if len(value) != 1 {
				return nil, false
			}
			*target = &value[0]
			keyCount++
		}
	}
	return out, len(query) == keyCount
}

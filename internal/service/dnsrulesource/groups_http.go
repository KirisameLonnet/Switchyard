package dnsrulesource

import (
	"net/http"
	"net/url"
	"strconv"
	"time"

	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/protobuf/encoding/protojson"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/service/browserwrite"
	"switchyard/internal/service/strictmessage"
)

const DomainGroupCatalogPath = "/v1/object-library/domain-groups"
const DomainGroupSavePath = "/v1/object-library/domain-groups:save"

func NewDomainGroupHTTPHandler(origin string, service *Service) (http.Handler, error) {
	if service == nil || service.auth == nil || service.authorize == nil || service.store == nil {
		return nil, controller.ErrServiceNotConfigured
	}
	if _, ok := service.store.(DomainGroupStore); !ok {
		return nil, controller.ErrServiceNotConfigured
	}
	server := khttp.NewServer(khttp.Timeout(15 * time.Second))
	server.Route("/").GET(DomainGroupCatalogPath, func(ctx khttp.Context) error {
		in := domainGroupQuery(ctx.Request())
		if in == nil {
			return groupError(compiler.ErrDNSDomainGroupInvalid)
		}
		khttp.SetOperation(ctx, v1.OperationDnsDomainGroupServiceGetDnsDomainGroups)
		out, err := service.GetDnsDomainGroups(ctx, in)
		return writeHTTP(ctx, out, err)
	})
	server.Route("/").POST(DomainGroupSavePath, func(ctx khttp.Context) error {
		var input v1.SaveDnsDomainGroupRequest
		const limit = 512 << 10
		raw := boundedDNSJSON(ctx, limit)
		if !strictmessage.ValidJSON(raw, &input, strictmessage.Limits{MaxBytes: limit, MaxDepth: 8, MaxList: compiler.MaxDNSPatternsPerGroup}) || protojson.Unmarshal(raw, &input) != nil {
			return groupError(compiler.ErrDNSDomainGroupInvalid)
		}
		khttp.SetOperation(ctx, v1.OperationDnsDomainGroupServiceSaveDnsDomainGroup)
		out, err := service.SaveDnsDomainGroup(ctx, &input)
		return writeHTTP(ctx, out, err)
	})
	guard, err := browserwrite.NewRestricted(origin, server)
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if r.Method == http.MethodGet && r.URL.Path == DomainGroupCatalogPath {
			server.ServeHTTP(w, r)
			return
		}
		guard.ServeHTTP(w, r)
	}), nil
}

func domainGroupQuery(r *http.Request) *v1.GetDnsDomainGroupsRequest {
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.URL.RawQuery) > 4096 {
		return nil
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(query["tenantId"]) != 1 || len(query["libraryId"]) != 1 {
		return nil
	}
	in := &v1.GetDnsDomainGroupsRequest{TenantId: query.Get("tenantId"), LibraryId: query.Get("libraryId")}
	fields := 2
	if group, found := query["groupId"]; found {
		if len(group) != 1 {
			return nil
		}
		in.GroupId = &group[0]
		fields++
	}
	if revision, found := query["revision"]; found {
		if len(revision) != 1 || in.GroupId == nil {
			return nil
		}
		value, err := strconv.ParseUint(revision[0], 10, 64)
		if err != nil {
			return nil
		}
		in.Revision = &value
		fields++
	}
	if len(query) != fields {
		return nil
	}
	return in
}

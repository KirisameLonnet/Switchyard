package dnsrulesource

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"time"
	"unicode/utf8"

	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/service/browserwrite"
)

const (
	CatalogPath = "/v1/object-library/dns-sources"
	PreviewPath = "/v1/object-library/dns-sources:preview"
	SavePath    = "/v1/object-library/dns-sources:save"
)

func NewHTTPHandler(origin string, service *Service) (http.Handler, error) {
	if service == nil || service.auth == nil || service.authorize == nil || service.store == nil || service.previews == nil {
		return nil, controller.ErrServiceNotConfigured
	}
	server := khttp.NewServer(khttp.Timeout(20 * time.Second))
	routes := server.Route("/")
	routes.GET(CatalogPath, func(ctx khttp.Context) error {
		in, ok := readCatalogQuery(ctx.Request())
		if !ok {
			return invalid()
		}
		khttp.SetOperation(ctx, v1.OperationDnsRuleSourceServiceGetDnsRuleSources)
		result, err := service.GetDnsRuleSources(ctx, in)
		return writeHTTP(ctx, result, err)
	})
	routes.POST(PreviewPath, func(ctx khttp.Context) error {
		var in v1.PreviewDnsRuleSourceRequest
		limit := int64((compiler.MaxIPRuleSourceBytes+2)/3*4 + 8<<10)
		if !decodeHTTP(ctx, &in, limit) {
			return invalid()
		}
		khttp.SetOperation(ctx, v1.OperationDnsRuleSourceServicePreviewDnsRuleSource)
		result, err := service.PreviewDnsRuleSource(ctx, &in)
		return writeHTTP(ctx, result, err)
	})
	routes.POST(SavePath, func(ctx khttp.Context) error {
		var in v1.SaveDnsRuleSourceRequest
		if !decodeHTTP(ctx, &in, 8<<10) {
			return invalid()
		}
		khttp.SetOperation(ctx, v1.OperationDnsRuleSourceServiceSaveDnsRuleSource)
		result, err := service.SaveDnsRuleSource(ctx, &in)
		return writeHTTP(ctx, result, err)
	})
	protected, err := browserwrite.NewRestricted(origin, server)
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if r.Method == http.MethodGet && r.URL.Path == CatalogPath {
			server.ServeHTTP(w, r)
			return
		}
		protected.ServeHTTP(w, r)
	}), nil
}

func readCatalogQuery(r *http.Request) (*v1.GetDnsRuleSourcesRequest, bool) {
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.URL.RawQuery) > 4096 {
		return nil, false
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(query["tenantId"]) != 1 || len(query["libraryId"]) != 1 {
		return nil, false
	}
	result := &v1.GetDnsRuleSourcesRequest{TenantId: query.Get("tenantId"), LibraryId: query.Get("libraryId")}
	if value, present := query["generation"]; present {
		if len(query) != 3 || len(value) != 1 {
			return nil, false
		}
		parsed, err := strconv.ParseUint(value[0], 10, 64)
		if err != nil {
			return nil, false
		}
		result.Generation = &parsed
	} else if len(query) != 2 {
		return nil, false
	}
	return result, true
}

func decodeHTTP(ctx khttp.Context, input proto.Message, limit int64) bool {
	raw := boundedDNSJSON(ctx, limit)
	if raw == nil {
		return false
	}
	// The generation travels as a decimal string to preserve uint64 values
	// in JavaScript clients.
	var generation struct {
		JSONName  json.RawMessage `json:"expectedGeneration"`
		ProtoName json.RawMessage `json:"expected_generation"`
	}
	if json.Unmarshal(raw, &generation) != nil {
		return false
	}
	declared := generation.JSONName
	if len(declared) == 0 {
		declared = generation.ProtoName
	}
	return len(declared) > 1 && declared[0] == '"' && protojson.Unmarshal(raw, input) == nil
}

func boundedDNSJSON(ctx khttp.Context, limit int64) []byte {
	r := ctx.Request()
	if r.Body == nil || r.ContentLength > limit || r.URL.RawQuery != "" || r.URL.ForceQuery || r.Header.Get("Content-Encoding") != "" {
		return nil
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return nil
	}
	writer := http.NewResponseController(ctx.Response())
	if writer.SetReadDeadline(time.Now().Add(5*time.Second)) != nil {
		return nil
	}
	defer func() { _ = writer.SetReadDeadline(time.Time{}) }()
	raw, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil || int64(len(raw)) > limit || !utf8.Valid(raw) {
		return nil
	}
	return raw
}

func writeHTTP(ctx khttp.Context, output proto.Message, err error) error {
	if err != nil {
		return err
	}
	data, err := (protojson.MarshalOptions{EmitDefaultValues: true}).Marshal(output)
	if err != nil {
		return sourceError(controller.ErrOutcomeUnknown)
	}
	ctx.Response().Header().Set("Content-Type", "application/json")
	_, err = ctx.Response().Write(data)
	return err
}

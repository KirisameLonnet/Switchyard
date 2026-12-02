package main

import (
	"mime"
	"net/http"
	"time"

	khttp "github.com/go-kratos/kratos/v2/transport/http"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/domain"
	"switchyard/internal/service/browserwrite"
	"switchyard/internal/service/inventory"
	"switchyard/internal/service/nativeimport"
)

func attachNativePolicyImport(server *khttp.Server, config serveConfig, auth inventory.Authenticator, authz *authorizer.Authorizer, store *etcd.Store, admission identityAdmission) (*nativeimport.Broker, error) {
	staticPrincipals := make(map[string]domain.NodeRecoveryScope, len(config.RoutedReceiptNodes))
	for _, principal := range config.RoutedReceiptNodes {
		staticPrincipals[principal.CertificateSHA256] = principal.Scope
	}
	queue, err := etcd.NewNativeImportQueue(store, staticPrincipals)
	if err != nil {
		return nil, err
	}
	broker, err := nativeimport.NewSharedBroker(queue)
	if err != nil {
		return nil, err
	}
	browser, err := nativeimport.NewBrowser(broker, auth, authz, store, nativeimport.NewCatalogMappings(store, authz))
	if err != nil {
		return nil, err
	}
	endpoints := khttp.NewServer(khttp.Timeout(15 * time.Second))
	v1.RegisterNativePolicyImportServiceHTTPServer(endpoints, browser)
	guard, err := browserwrite.NewRestricted(config.BrowserOrigin, admission.guard(endpoints))
	if err != nil {
		return nil, err
	}
	for _, path := range []string{"/v1/native-import/sources", "/v1/native-import/job", "/v1/native-import/egresses"} {
		server.Handle(path, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			if r.Method != http.MethodGet || len(r.URL.RawQuery) > 4096 || r.ContentLength != 0 {
				http.Error(w, "原有规则查询参数无效", http.StatusBadRequest)
				return
			}
			endpoints.ServeHTTP(w, r)
		}))
	}
	server.Handle("/v1/native-import/jobs", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		const limit = 256 << 10
		if err != nil || media != "application/json" || r.URL.RawQuery != "" || r.URL.ForceQuery ||
			r.ContentLength > limit || r.Header.Get("Content-Encoding") != "" {
			http.Error(w, "原有规则导入请求无效", http.StatusBadRequest)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		guard.ServeHTTP(w, r)
	}))
	return broker, nil
}

package main

import (
	khttp "github.com/go-kratos/kratos/v2/transport/http"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/adapters/rulesource"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/service/dnsrulesource"
	"switchyard/internal/service/inventory"
)

func attachDNSRuleSources(server *khttp.Server, config serveConfig, auth inventory.Authenticator, authz *authorizer.Authorizer, store *etcd.Store, admission identityAdmission) error {
	var fetcher *rulesource.HTTPSFetcher
	if len(config.DNSRuleSourceHosts) != 0 {
		var err error
		fetcher, err = rulesource.NewHTTPSFetcher(config.DNSRuleSourceHosts, nil)
		if err != nil {
			return err
		}
	}
	service, err := dnsrulesource.New(auth, authz, store, fetcher, nil)
	if err != nil {
		return err
	}
	handler, err := dnsrulesource.NewHTTPHandler(config.BrowserOrigin, service)
	if err != nil {
		return err
	}
	server.Handle(dnsrulesource.CatalogPath, handler)
	server.Handle(dnsrulesource.PreviewPath, admission.guard(handler))
	server.Handle(dnsrulesource.SavePath, admission.guard(handler))
	domainGroups, err := dnsrulesource.NewDomainGroupHTTPHandler(config.BrowserOrigin, service)
	if err != nil {
		return err
	}
	server.Handle(dnsrulesource.DomainGroupCatalogPath, domainGroups)
	server.Handle(dnsrulesource.DomainGroupSavePath, admission.guard(domainGroups))
	runtime, err := dnsrulesource.NewRuntimeHTTPHandler(service)
	if err != nil {
		return err
	}
	server.Handle(dnsrulesource.RuntimePath, runtime)
	server.Handle(dnsrulesource.ResolversPath, runtime)
	return nil
}

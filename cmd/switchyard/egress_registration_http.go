package main

import (
	khttp "github.com/go-kratos/kratos/v2/transport/http"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/adapters/postgres"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/service/egress"
	"switchyard/internal/service/inventory"
)

func attachEgressRegistrations(server *khttp.Server, config serveConfig, auth inventory.Authenticator, authz *authorizer.Authorizer, store *etcd.Store, ledger *postgres.GrantLedger, admission identityAdmission) error {
	publisher, err := grantadmin.New(ledger, store, config.Recovery.Epoch)
	if err != nil {
		return err
	}
	grants, err := grantadmin.NewPolicyPackageGrants(ledger, store, authz, publisher)
	if err != nil {
		return err
	}
	service, err := egress.NewRegistrationService(auth, authz, store, grants)
	if err != nil {
		return err
	}
	handler, err := egress.NewRegistrationHTTPHandler(config.BrowserOrigin, service)
	if err != nil {
		return err
	}
	server.Handle(egress.GetRegistrationPath, handler)
	server.Handle(egress.GetReferencesPath, handler)
	server.Handle(egress.CreateRegistrationPath, admission.guard(handler))
	server.Handle(egress.UpdateRegistrationPath, admission.guard(handler))
	return nil
}

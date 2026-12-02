package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strconv"

	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/grpc"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/adapters/postgres"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/auth/clientmtls"
	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/nodeenrollment"
)

type serveNodeEnrollment struct {
	CACertFile        string `json:"caCertFile"`
	CAKeyFile         string `json:"caKeyFile"`
	InventoryEndpoint string `json:"inventoryEndpoint"`
	PackageDirectory  string `json:"packageDirectory,omitempty"`
	BootstrapCAFile   string `json:"bootstrapCaFile,omitempty"`
}

func attachNodeEnrollment(server *khttp.Server, config serveConfig, auth controlAuthenticator, authorize *authorizer.Authorizer, store *etcd.Store,
	ledger *postgres.GrantLedger,
) (*nodeenrollment.Service, *x509.Certificate, error) {
	if config.NodeEnrollment == nil {
		return nil, nil, nil
	}
	settings := config.NodeEnrollment
	host, port, err := net.SplitHostPort(settings.InventoryEndpoint)
	num, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || host == "" || num == 0 || config.GRPC.Inventory == "" {
		return nil, nil, errors.New("node enrollment requires a reachable inventory gRPC endpoint")
	}
	key, err := tls.LoadX509KeyPair(settings.CACertFile, settings.CAKeyFile)
	if err != nil {
		return nil, nil, errors.New("node enrollment CA could not be loaded")
	}
	issuer, err := nodeenrollment.NewIssuer(key)
	if err != nil {
		return nil, nil, err
	}
	ca, err := x509.ParseCertificate(key.Certificate[0])
	if err != nil {
		return nil, nil, errors.New("node enrollment CA is invalid")
	}
	service, err := nodeenrollment.New(auth, clientmtls.Authenticator{}, authorize, store, issuer, config.BrowserOrigin, settings.InventoryEndpoint)
	if err != nil {
		return nil, nil, err
	}
	publisher, err := grantadmin.New(ledger, store, config.Recovery.Epoch)
	if err != nil {
		return nil, nil, err
	}
	grants, err := grantadmin.NewPolicyPackageGrants(ledger, store, authorize, publisher)
	if err != nil {
		return nil, nil, err
	}
	service.WithInventoryAccess(func(ctx context.Context, actor string, spec domain.NodeEnrollmentSpec) error {
		management, err := authorize.AuthorizeTenantManage(ctx, actor, spec.TenantID)
		if errors.Is(err, controller.ErrForbidden) {
			return nil // Delegated enrollment does not grant administration.
		}
		if err != nil {
			return err
		}
		return grants.GrantNewNodeInventory(ctx, actor, spec, management)
	})
	packages, err := nodeenrollment.LoadPackages(settings.PackageDirectory, settings.BootstrapCAFile)
	if err != nil {
		return nil, nil, err
	}
	service.WithPackages(packages)
	if err := nodeenrollment.RegisterHTTP(server, service); err != nil {
		service.Close()
		return nil, nil, err
	}
	if settings.PackageDirectory != "" {
		server.HandlePrefix(nodeenrollment.PackagePath, packages)
	}
	return service, ca, nil
}

func registerNodeCertificateRotation(server grpc.ServiceRegistrar, service *nodeenrollment.Service) {
	v1.RegisterNodeBootstrapServiceServer(server, service)
}

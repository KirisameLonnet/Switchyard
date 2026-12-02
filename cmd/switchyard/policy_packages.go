package main

import (
	"io"
	"mime"
	"net/http"
	"net/url"
	"time"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/adapters/postgres"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/service/browserwrite"
	"switchyard/internal/service/inventory"
	"switchyard/internal/service/policypackage"
)

func attachPolicyPackages(server *khttp.Server, config serveConfig, auth inventory.Authenticator, authz *authorizer.Authorizer, store *etcd.Store, ledger *postgres.GrantLedger, admission identityAdmission) error {
	publisher, err := grantadmin.New(ledger, store, config.Recovery.Epoch)
	if err != nil {
		return err
	}
	grants, err := grantadmin.NewPolicyPackageGrants(ledger, store, authz, publisher)
	if err != nil {
		return err
	}
	service, err := policypackage.New(auth, authz, store, grants)
	if err != nil {
		return err
	}
	server.Route("/").GET("/v1/policy-package", func(ctx khttp.Context) error {
		ctx.Response().Header().Set("Cache-Control", "no-store")
		request := ctx.Request()
		query, err := url.ParseQuery(request.URL.RawQuery)
		if err != nil || len(request.URL.RawQuery) > 2048 || request.ContentLength != 0 ||
			len(query) != 2 || len(query["tenantId"]) != 1 || len(query["resourceId"]) != 1 {
			return invalidPolicyPackageHTTP()
		}
		khttp.SetOperation(ctx, v1.OperationPolicyPackageServiceGetPolicyPackage)
		result, err := service.GetPolicyPackage(ctx, &v1.GetPolicyPackageRequest{TenantId: query.Get("tenantId"), ResourceId: query.Get("resourceId")})
		if err != nil {
			return err
		}
		return ctx.Result(http.StatusOK, result)
	})
	write := khttp.NewServer(khttp.Timeout(15 * time.Second))
	write.Route("/").POST("/v1/policy-packages", func(ctx khttp.Context) error {
		var input v1.CreatePolicyPackageRequest
		if err := bindPolicyPackageHTTP(ctx, &input, 8<<10); err != nil {
			return err
		}
		khttp.SetOperation(ctx, v1.OperationPolicyPackageServiceCreatePolicyPackage)
		result, err := service.CreatePolicyPackage(ctx, &input)
		if err != nil {
			return err
		}
		return ctx.Result(http.StatusOK, result)
	})
	write.Route("/").POST("/v1/policy-package:update", func(ctx khttp.Context) error {
		var input v1.UpdatePolicyPackageRequest
		if err := bindPolicyPackageHTTP(ctx, &input, 720<<10); err != nil {
			return err
		}
		khttp.SetOperation(ctx, v1.OperationPolicyPackageServiceUpdatePolicyPackage)
		result, err := service.UpdatePolicyPackage(ctx, &input)
		if err != nil {
			return err
		}
		return ctx.Result(http.StatusOK, result)
	})
	guard, err := browserwrite.NewRestricted(config.BrowserOrigin, admission.guard(write))
	if err != nil {
		return err
	}
	server.Handle("/v1/policy-packages", guard)
	server.Handle("/v1/policy-package:update", guard)
	return nil
}

func invalidPolicyPackageHTTP() error {
	return kerrors.BadRequest("POLICY_PACKAGE_INVALID", "Invalid policy package request")
}

func bindPolicyPackageHTTP(ctx khttp.Context, message proto.Message, limit int64) error {
	ctx.Response().Header().Set("Cache-Control", "no-store")
	request := ctx.Request()
	media, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || request.Body == nil || request.ContentLength > limit ||
		request.URL.RawQuery != "" || request.URL.ForceQuery || request.Header.Get("Content-Encoding") != "" {
		return invalidPolicyPackageHTTP()
	}
	reader := http.NewResponseController(ctx.Response())
	if reader.SetReadDeadline(time.Now().Add(5*time.Second)) != nil {
		return invalidPolicyPackageHTTP()
	}
	defer func() { _ = reader.SetReadDeadline(time.Time{}) }()
	raw, err := io.ReadAll(io.LimitReader(request.Body, limit+1))
	if err != nil || int64(len(raw)) > limit || protojson.Unmarshal(raw, message) != nil {
		return invalidPolicyPackageHTTP()
	}
	return nil
}

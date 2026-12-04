package main

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	khttp "github.com/go-kratos/kratos/v2/transport/http"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

const (
	devicePolicyTargetPath      = "/v1/device-policy/target"
	devicePolicyTargetStartPath = "/v1/device-policy/target:verify"
)

type devicePolicyTargetSetting struct {
	TenantID    string `json:"tenantId"`
	NodeID      string `json:"nodeId"`
	NamespaceID string `json:"namespaceId"`
	ResourceID  string `json:"resourceId"`
}

func devicePolicyTargetSettings(settings []devicePolicyTargetSetting, allowed []etcd.RoutedResourceScope) (map[domain.NodeRecoveryScope]string, error) {
	result := make(map[domain.NodeRecoveryScope]string, len(settings))
	coordinated := make(map[etcd.RoutedResourceScope]bool, len(allowed))
	for _, scope := range allowed {
		coordinated[scope] = true
	}
	for _, item := range settings {
		scope := domain.NodeRecoveryScope{TenantID: item.TenantID, NodeID: item.NodeID, NamespaceID: item.NamespaceID}
		target := etcd.RoutedResourceScope{TenantID: item.TenantID, ResourceID: item.ResourceID}
		if !(domain.InventoryObservationScope{NodeRecoveryScope: scope, IngressPointID: "deployment"}).Valid() ||
			!domain.ValidPolicyPackageScope(item.TenantID, item.ResourceID) || domain.IsManagedPolicyPackageID(item.ResourceID) ||
			!coordinated[target] || result[scope] != "" {
			return nil, errors.New("device policy verification must match a unique coordinated deployment scope")
		}
		coordinated[target] = false
		result[scope] = item.ResourceID
	}
	return result, nil
}

func (s devicePolicyBrowser) authorizeDevicePolicyTarget(ctx context.Context, actor string, scope domain.NodeRecoveryScope,
	allocate bool,
) (controller.AtomicCommit, error) {
	management, err := s.authz.AuthorizeTenantManage(ctx, actor, scope.TenantID)
	if err != nil {
		return controller.AtomicCommit{}, err
	}
	if resource := s.verifiers[scope]; resource != "" {
		return s.authorizedTarget(ctx, actor, scope.TenantID, resource)
	}
	resource, err := s.store.EnrolledNativePolicyTarget(ctx, scope)
	if errors.Is(err, domain.ErrNodeEnrollmentDenied) || errors.Is(err, domain.ErrNodeEnrollmentInvalid) {
		return controller.AtomicCommit{}, controller.ErrIntentNotFound
	}
	if err != nil {
		return controller.AtomicCommit{}, err
	}
	target, err := s.authorizedTarget(ctx, actor, scope.TenantID, resource)
	if !allocate || !errors.Is(err, controller.ErrForbidden) {
		return target, err
	}
	if err := s.grants.GrantEnrolledDevicePolicyTarget(ctx, actor, scope, management); err != nil {
		return controller.AtomicCommit{}, err
	}
	return s.authorizedTarget(ctx, actor, scope.TenantID, resource)
}

func (s devicePolicyBrowser) targetVerificationAvailable(ctx context.Context, actor string, scope domain.NodeRecoveryScope) bool {
	if _, err := s.authz.AuthorizeTenantManage(ctx, actor, scope.TenantID); err != nil {
		return false
	}
	if resource := s.verifiers[scope]; resource != "" {
		_, err := s.authorizedTarget(ctx, actor, scope.TenantID, resource)
		return err == nil
	}
	_, err := s.store.EnrolledNativePolicyTarget(ctx, scope)
	return err == nil
}

func (s devicePolicyBrowser) startTarget(ctx khttp.Context) error {
	var input v1.StartDevicePolicyTargetRequest
	if err := bindPolicyPackageHTTP(ctx, &input, 12<<10); err != nil {
		return err
	}
	actor, err := tenantMemberActor(ctx, s.auth)
	if err != nil {
		return err
	}
	subject := deviceSubject(input.Subject)
	scope, err := s.roleScope(ctx, actor, subject, false)
	if err != nil {
		return devicePolicyError(err)
	}
	target, err := s.authorizeDevicePolicyTarget(ctx, actor, scope, true)
	if err != nil {
		return devicePolicyError(err)
	}
	if view, known, err := s.store.RecheckMeshDevicePolicyTarget(ctx, target, scope, subject, s.authz); err != nil || known {
		return writeDeviceTargetResult(ctx, view, err)
	}
	view, err := s.store.StartDevicePolicyTargetRegistration(ctx, target, scope, input.OperationId, s.authz)
	return writeDeviceTargetResult(ctx, view, err)
}

func (s devicePolicyBrowser) targetStatus(ctx khttp.Context) error {
	actor, err := tenantMemberActor(ctx, s.auth)
	if err != nil {
		return err
	}
	r := ctx.Request()
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(r.URL.RawQuery) > 4096 || len(query) != 4 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 ||
		len(query["tenantId"]) != 1 || len(query["nodeId"]) != 1 || len(query["namespaceId"]) != 1 || len(query["registrationId"]) != 1 {
		return devicePolicyError(controller.ErrInvalidRequest)
	}
	scope := domain.NodeRecoveryScope{TenantID: query.Get("tenantId"), NodeID: query.Get("nodeId"), NamespaceID: query.Get("namespaceId")}
	target, err := s.authorizeDevicePolicyTarget(ctx, actor, scope, false)
	if err != nil {
		return devicePolicyError(err)
	}
	view, err := s.store.GetDevicePolicyTargetRegistration(ctx, target, scope, query.Get("registrationId"), s.authz)
	return writeDeviceTargetResult(ctx, view, err)
}

func writeDeviceTargetResult(ctx khttp.Context, view etcd.DevicePolicyTargetRegistrationView, err error) error {
	if errors.Is(err, etcd.ErrDevicePolicyTargetOccupied) {
		conflict := kerrors.Conflict("DEVICE_POLICY_TARGET_OCCUPIED", "The node or deployment resource already has native policy state")
		if source, known := etcd.DevicePolicyConflictSource(err); known {
			return conflict.WithMetadata(map[string]string{"source": source.String()})
		}
		return conflict
	}
	if err != nil {
		return devicePolicyError(err)
	}
	ctx.Response().Header().Set("Cache-Control", "no-store")
	return ctx.Result(http.StatusOK, &v1.DevicePolicyTargetRegistration{RegistrationId: view.ID, State: view.State,
		FailureCode: view.FailureCode, FailureSummary: view.FailureSummary, ExpiresAt: view.ExpiresAt.UTC().Format(time.RFC3339Nano)})
}

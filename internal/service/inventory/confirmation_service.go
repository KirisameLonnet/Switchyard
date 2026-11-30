package inventory

import (
	"context"
	"errors"
	"strings"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

var ErrConfirmationChanged = errors.New("interface confirmation or observation changed")

type InterfaceConfirmer interface {
	ConfirmInterface(context.Context, Principal, domain.InventoryConfirmationRequest) (domain.InventoryInterfaceConfirmation, error)
}

func confirmationRequest(req *v1.ConfirmInterfaceIdentityRequest) domain.InventoryConfirmationRequest {
	source := domain.InventorySource{NativeKey: req.GetSourceKey()}
	switch req.GetSourceKind() {
	case v1.InventorySourceKind_INVENTORY_SOURCE_KIND_LINUX_NETLINK:
		source.Kind = domain.InventoryLinuxNetlink
	case v1.InventorySourceKind_INVENTORY_SOURCE_KIND_OPENWRT_NETIFD:
		source.Kind = domain.InventoryOpenWrtNetifd
	case v1.InventorySourceKind_INVENTORY_SOURCE_KIND_OPNSENSE_CONFIGD:
		source.Kind = domain.InventoryOPNsenseConfigd
	}
	return domain.InventoryConfirmationRequest{Reference: domain.InventoryInterfaceReference{Scope: domain.InventoryObservationScope{NodeRecoveryScope: domain.NodeRecoveryScope{TenantID: req.GetTenantId(), NodeID: req.GetNodeId(), NamespaceID: req.GetNamespaceId()}, IngressPointID: req.GetIngressPointId()}, Source: source, InterfaceID: req.GetInterfaceId()}, OperationID: req.GetOperationId(), ExpectedRevision: req.GetExpectedRevision(), ObservationSHA256: req.GetObservationSha256()}
}

func (s *Service) confirmInterface(ctx context.Context, req *v1.ConfirmInterfaceIdentityRequest) (*v1.ConfirmInterfaceIdentityResponse, error) {
	request := confirmationRequest(req)
	if ctx == nil || req == nil || !request.Valid() || len(req.ProtoReflect().GetUnknown()) != 0 {
		return nil, kerrors.BadRequest("INVALID_REQUEST", "A valid exact interface, observation and revision are required")
	}
	if !s.configured() || isNil(s.confirmer) {
		return nil, kerrors.ServiceUnavailable("INVENTORY_NOT_CONFIGURED", "Interface confirmation is unavailable")
	}
	if err := contextFailure(ctx); err != nil {
		return nil, err
	}
	principal, err := s.authenticator.Authenticate(ctx)
	if cancelled := contextFailure(ctx); cancelled != nil {
		return nil, cancelled
	}
	if onlySentinel(err, ErrUnauthenticated) || err == nil && strings.TrimSpace(principal.ID) == "" {
		return nil, kerrors.Unauthorized("UNAUTHENTICATED", "Authentication is required")
	}
	if err != nil {
		return nil, kerrors.ServiceUnavailable("AUTHENTICATION_UNAVAILABLE", "Authentication is unavailable")
	}
	record, err := s.confirmer.ConfirmInterface(ctx, principal, request)
	if cancelled := contextFailure(ctx); cancelled != nil {
		return nil, cancelled
	}
	if onlySentinel(err, ErrSubjectForbidden) {
		return nil, kerrors.Forbidden("PERMISSION_DENIED", "Access is denied")
	}
	if onlySentinel(err, ErrSubjectAuthorizationUnavailable) {
		return nil, kerrors.ServiceUnavailable("AUTHORIZATION_UNAVAILABLE", "Authorization is unavailable")
	}
	if onlySentinel(err, ErrConfirmationChanged) {
		return nil, kerrors.Conflict("INVENTORY_CHANGED", "Interface observation or confirmation changed")
	}
	if err != nil {
		return nil, kerrors.ServiceUnavailable("OUTCOME_UNKNOWN", "Interface confirmation outcome is unavailable")
	}
	if !record.Valid() || record.Reference != request.Reference || record.ActorID != principal.ID || record.OperationID != request.OperationID || record.Revision != request.ExpectedRevision+1 || record.ObservationSHA256 != request.ObservationSHA256 {
		return nil, kerrors.InternalServer("INVENTORY_INCONSISTENT", "Inventory data is inconsistent")
	}
	return &v1.ConfirmInterfaceIdentityResponse{Confirmation: projectInventoryConfirmation(record)}, nil
}

package work

import (
	"context"
	"encoding/json"
	"errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

type roleBindingAuthority interface {
	CurrentRoleBinding(context.Context, domain.NodeRecoveryScope, string) (domain.RoleBindingCurrent, error)
	RecordRoleBindingInstallation(context.Context, domain.SignedRoleBindingInstallation) error
}

func (s *RoutedReceiptService) CurrentRoleBinding(ctx context.Context, request *v1.CurrentRoleBindingRequest) (*v1.CurrentRoleBindingResponse, error) {
	scope, err := s.nodeScope(ctx)
	if err != nil {
		return nil, err
	}
	if !domain.IsRoleBindingResourceID(request.GetResourceId()) {
		return nil, status.Error(codes.InvalidArgument, "invalid role binding resource")
	}
	authority, ok := s.writer.(roleBindingAuthority)
	if !ok {
		return nil, status.Error(codes.Unavailable, "binding authority unavailable")
	}
	current, err := authority.CurrentRoleBinding(ctx, scope, request.GetResourceId())
	if errors.Is(err, domain.ErrRoleBindingNotIssued) {
		return nil, status.Error(codes.NotFound, "no role binding assignment")
	}
	if err != nil {
		return nil, bindingAuthorityFailure(err)
	}
	p := current.Permit
	if !p.Valid() || p.RecoveryScope() != scope || p.ResourceID != request.GetResourceId() {
		return nil, status.Error(codes.Unavailable, "binding authority response invalid")
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "binding authority response invalid")
	}
	return &v1.CurrentRoleBindingResponse{Permit: raw, Recorded: current.Recorded}, nil
}

func (s *RoutedReceiptService) RecordRoleBindingReceipt(ctx context.Context, request *v1.RecordRoleBindingReceiptRequest) (*v1.RecordRoleBindingReceiptResponse, error) {
	scope, err := s.nodeScope(ctx)
	if err != nil {
		return nil, err
	}
	var r domain.SignedRoleBindingInstallation
	if !decodeRoutedObservation(request.GetSignedReceipt(), &r) || !r.Installation.Permit.Valid() {
		return nil, status.Error(codes.InvalidArgument, "invalid role binding receipt")
	}
	if r.Installation.Permit.RecoveryScope() != scope {
		return nil, status.Error(codes.PermissionDenied, "binding receipt scope is not authorized")
	}
	authority, ok := s.writer.(roleBindingAuthority)
	if !ok {
		return nil, status.Error(codes.Unavailable, "binding authority unavailable")
	}
	if err := authority.RecordRoleBindingInstallation(ctx, r); err != nil {
		return nil, bindingAuthorityFailure(err)
	}
	return &v1.RecordRoleBindingReceiptResponse{}, nil
}

func bindingAuthorityFailure(err error) error {
	if errors.Is(err, domain.ErrRoleBindingInstallation) {
		return status.Error(codes.FailedPrecondition, "binding authority verification failed")
	}
	return status.Error(codes.Unavailable, "binding authority unavailable")
}

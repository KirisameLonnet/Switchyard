package work

import (
	"context"
	"errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

const routeStageMessageLimit = 128 << 10

type routeStageAuthority interface {
	ClaimRouteStage(context.Context, domain.RouteStagePermit) ([]byte, error)
	RecordRouteStageReceipt(context.Context, domain.SignedRouteStageReceipt) error
}

func (s *RoutedReceiptService) ClaimRouteStage(ctx context.Context, request *v1.ClaimRouteStageRequest) (*v1.ClaimRouteStageResponse, error) {
	scope, err := s.nodeScope(ctx)
	if err != nil {
		return nil, err
	}
	var permit domain.RouteStagePermit
	if !decodeCanonicalNodeMessage(request.GetPermit(), &permit, routeStageMessageLimit) || !permit.Valid() {
		return nil, status.Error(codes.InvalidArgument, "invalid route stage permit")
	}
	if permit.Target.Scope != scope {
		return nil, status.Error(codes.PermissionDenied, "route stage scope is not authorized")
	}
	authority, ok := s.writer.(routeStageAuthority)
	if !ok {
		return nil, status.Error(codes.Unavailable, "route stage authority is unavailable")
	}
	artifact, err := authority.ClaimRouteStage(ctx, permit)
	if err != nil {
		return nil, routeStageFailure(err)
	}
	return &v1.ClaimRouteStageResponse{Artifact: artifact}, nil
}

func (s *RoutedReceiptService) RecordRouteStageReceipt(ctx context.Context, request *v1.RecordRouteStageReceiptRequest) (*v1.RecordRouteStageReceiptResponse, error) {
	scope, err := s.nodeScope(ctx)
	if err != nil {
		return nil, err
	}
	var receipt domain.SignedRouteStageReceipt
	if !decodeCanonicalNodeMessage(request.GetSignedReceipt(), &receipt, routeStageMessageLimit) || !receipt.Receipt.Permit.Valid() {
		return nil, status.Error(codes.InvalidArgument, "invalid signed route stage receipt")
	}
	if receipt.Receipt.Permit.Target.Scope != scope {
		return nil, status.Error(codes.PermissionDenied, "route stage scope is not authorized")
	}
	authority, ok := s.writer.(routeStageAuthority)
	if !ok {
		return nil, status.Error(codes.Unavailable, "route stage authority is unavailable")
	}
	if err := authority.RecordRouteStageReceipt(ctx, receipt); err != nil {
		return nil, routeStageFailure(err)
	}
	return &v1.RecordRouteStageReceiptResponse{}, nil
}

func routeStageFailure(err error) error {
	if errors.Is(err, domain.ErrRouteStagePermit) || errors.Is(err, domain.ErrRouteStageReceipt) {
		return status.Error(codes.FailedPrecondition, "route stage verification failed")
	}
	return status.Error(codes.Unavailable, "route stage authority is unavailable")
}

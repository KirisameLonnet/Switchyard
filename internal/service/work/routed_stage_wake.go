package work

import (
	"context"
	"errors"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

const routeStageWaitLimit = 5 * time.Second

type routeStageWaiter interface {
	WaitRouteStagePermit(context.Context, domain.NodeRecoveryScope, [2]string) error
}

func (s *RoutedReceiptService) WaitRouteStagePermit(ctx context.Context, request *v1.WaitRouteStagePermitRequest) (*v1.WaitRouteStagePermitResponse, error) {
	scope, writer, err := s.routeStageContext(ctx)
	if err != nil {
		return nil, err
	}
	requested := domain.NodeRecoveryScope{TenantID: request.GetTenantId(), NodeID: request.GetNodeId(), NamespaceID: request.GetNamespaceId()}
	if scope != requested {
		return nil, status.Error(codes.PermissionDenied, "route stage wait scope is not authorized")
	}
	seen := [2]string{request.GetSeenProtectOperationId(), request.GetSeenActivateOperationId()}
	for _, operation := range seen {
		if operation != "" && !validID(operation) {
			return nil, status.Error(codes.InvalidArgument, "invalid observed route stage operation")
		}
	}
	waiter, ok := writer.(routeStageWaiter)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "route stage wait is unavailable")
	}
	wait, cancel := context.WithTimeout(ctx, routeStageWaitLimit)
	defer cancel()
	err = waiter.WaitRouteStagePermit(wait, scope, seen)
	switch {
	case ctx.Err() != nil:
		return nil, status.FromContextError(ctx.Err()).Err()
	case errors.Is(wait.Err(), context.DeadlineExceeded):
		return &v1.WaitRouteStagePermitResponse{}, nil
	case errors.Is(err, domain.ErrRouteStageWaitInUse):
		return nil, status.Error(codes.ResourceExhausted, "node already has a route stage wait")
	case err != nil:
		return nil, routeStageAdmissionError(err)
	}
	// An assignment or permit may change while the request is waiting. The
	// node gets a discovery hint only, with fresh credential admission.
	current, _, err := s.routeStageContext(ctx)
	if err != nil {
		return nil, err
	}
	if scope != current {
		return nil, status.Error(codes.PermissionDenied, "route stage wait scope changed")
	}
	return &v1.WaitRouteStagePermitResponse{Changed: true}, nil
}

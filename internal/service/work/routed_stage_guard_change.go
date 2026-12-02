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

type routeStageGuardChanger interface {
	PrepareRouteStageGuardChange(context.Context, domain.SignedRouteStageReceipt, string) (domain.RouteStageGuardChange, []byte, error)
	ClaimRouteStageGuardChange(context.Context, domain.SignedRouteStageReceipt, domain.RouteStageGuardChange) ([]byte, error)
}

func (s *RoutedReceiptService) guardChangePrincipal(ctx context.Context, raw []byte) (domain.SignedRouteStageReceipt, RoutedReceiptWriter, error) {
	var proof domain.SignedRouteStageReceipt
	scope, writer, err := s.routeStageContext(ctx)
	if err != nil {
		return proof, nil, err
	}
	if !decodeCanonicalNodeMessage(raw, &proof, routeStageMessageLimit) || !proof.Receipt.Permit.Valid() ||
		proof.Receipt.Permit.Target.Stage != domain.ActivateIngress || !proof.Receipt.Permit.Target.SupportsRouteGuard() {
		return proof, nil, status.Error(codes.InvalidArgument, "invalid guard change activation")
	}
	if proof.Receipt.Permit.Target.Scope != scope {
		return proof, nil, status.Error(codes.PermissionDenied, "guard change scope is not authorized")
	}
	return proof, writer, nil
}

func (s *RoutedReceiptService) PrepareRouteStageGuardChange(ctx context.Context, req *v1.PrepareRouteStageGuardChangeRequest) (*v1.PrepareRouteStageGuardChangeResponse, error) {
	proof, stageWriter, err := s.guardChangePrincipal(ctx, req.GetSignedReceipt())
	if err != nil {
		return nil, err
	}
	if req.GetAction() != "protect" && req.GetAction() != "resume" {
		return nil, status.Error(codes.InvalidArgument, "invalid guard change action")
	}
	writer, ok := stageWriter.(routeStageGuardChanger)
	if !ok {
		return nil, status.Error(codes.Unavailable, "guard change authority unavailable")
	}
	change, artifact, err := writer.PrepareRouteStageGuardChange(ctx, proof, req.GetAction())
	if errors.Is(err, domain.ErrRouteStageNotIssued) {
		return nil, status.Error(codes.NotFound, "no verified dependency conflict")
	}
	if err != nil {
		return nil, routeStageFailure(err)
	}
	raw, err := json.Marshal(change)
	if err != nil {
		return nil, status.Error(codes.Internal, "invalid guard change")
	}
	return &v1.PrepareRouteStageGuardChangeResponse{Change: raw, Artifact: artifact}, nil
}

func (s *RoutedReceiptService) ClaimRouteStageGuardChange(ctx context.Context, req *v1.ClaimRouteStageGuardChangeRequest) (*v1.ClaimRouteStageGuardChangeResponse, error) {
	proof, stageWriter, err := s.guardChangePrincipal(ctx, req.GetSignedReceipt())
	if err != nil {
		return nil, err
	}
	var change domain.RouteStageGuardChange
	if !decodeCanonicalNodeMessage(req.GetChange(), &change, routeStageSampleLimit) || !change.Valid() || !change.Matches(proof) {
		return nil, status.Error(codes.InvalidArgument, "invalid guard change")
	}
	writer, ok := stageWriter.(routeStageGuardChanger)
	if !ok {
		return nil, status.Error(codes.Unavailable, "guard change authority unavailable")
	}
	artifact, err := writer.ClaimRouteStageGuardChange(ctx, proof, change)
	if err != nil {
		return nil, routeStageFailure(err)
	}
	return &v1.ClaimRouteStageGuardChangeResponse{Artifact: artifact}, nil
}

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

const routeStageMessageLimit = 128 << 10
const routeStageSampleLimit = 8 << 10

type routeStageAuthority interface {
	ClaimRouteStage(context.Context, domain.RouteStagePermit) ([]byte, error)
	RecordRouteStageReceipt(context.Context, domain.SignedRouteStageReceipt) error
}

type routeStageObserver interface {
	ClaimRouteStageObservation(context.Context, domain.SignedRouteStageReceipt) ([]byte, error)
	RecordRouteStageObservation(context.Context, domain.SignedRouteStageObservation) error
}

type routeStageGuardObserver interface {
	ClaimRouteStageGuardObservation(context.Context, domain.SignedRouteStageReceipt) ([]byte, error)
	RecordRouteStageGuardObservation(context.Context, domain.SignedRouteStageGuardObservation) error
}

type routeStageReader interface {
	CurrentRouteStage(context.Context, domain.NodeRecoveryScope, domain.NativeStage) (domain.RouteStageCurrent, error)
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

func (s *RoutedReceiptService) CurrentRouteStage(ctx context.Context, request *v1.CurrentRouteStageRequest) (*v1.CurrentRouteStageResponse, error) {
	scope, err := s.nodeScope(ctx)
	if err != nil {
		return nil, err
	}
	stage := domain.NativeStage(request.GetStage())
	if !stage.IsRouteStage() {
		return nil, status.Error(codes.InvalidArgument, "invalid native route stage")
	}
	reader, ok := s.writer.(routeStageReader)
	if !ok {
		return nil, status.Error(codes.Unavailable, "route stage authority is unavailable")
	}
	current, err := reader.CurrentRouteStage(ctx, scope, stage)
	if errors.Is(err, domain.ErrRouteStageNotIssued) {
		return nil, status.Error(codes.NotFound, "no current route stage")
	}
	if err != nil {
		return nil, routeStageFailure(err)
	}
	permit := current.Permit
	if permit.Target.Scope != scope || permit.Target.Stage != stage || !permit.Valid() {
		return nil, routeStageFailure(domain.ErrRouteStagePermit)
	}
	raw, err := json.Marshal(permit)
	if err != nil || len(raw) > routeStageMessageLimit {
		return nil, routeStageFailure(domain.ErrRouteStagePermit)
	}
	return &v1.CurrentRouteStageResponse{Permit: raw, Recorded: current.Recorded}, nil
}

func (s *RoutedReceiptService) ClaimRouteStageObservation(ctx context.Context, request *v1.ClaimRouteStageObservationRequest) (*v1.ClaimRouteStageObservationResponse, error) {
	scope, err := s.nodeScope(ctx)
	if err != nil {
		return nil, err
	}
	var proof domain.SignedRouteStageReceipt
	if !decodeCanonicalNodeMessage(request.GetSignedReceipt(), &proof, routeStageMessageLimit) || !proof.Receipt.Permit.Valid() {
		return nil, status.Error(codes.InvalidArgument, "invalid signed route stage receipt")
	}
	if proof.Receipt.Permit.Target.Scope != scope {
		return nil, status.Error(codes.PermissionDenied, "route stage scope is not authorized")
	}
	observer, ok := s.writer.(routeStageObserver)
	if !ok {
		return nil, status.Error(codes.Unavailable, "route stage authority is unavailable")
	}
	raw, err := observer.ClaimRouteStageObservation(ctx, proof)
	if err != nil {
		return nil, routeStageFailure(err)
	}
	return &v1.ClaimRouteStageObservationResponse{Artifact: raw}, nil
}

func (s *RoutedReceiptService) RecordRouteStageObservation(ctx context.Context, request *v1.RecordRouteStageObservationRequest) (*v1.RecordRouteStageObservationResponse, error) {
	scope, err := s.nodeScope(ctx)
	if err != nil {
		return nil, err
	}
	var sample domain.SignedRouteStageObservation
	if !decodeCanonicalNodeMessage(request.GetSignedObservation(), &sample, routeStageSampleLimit) || !sample.Observation.Valid() {
		return nil, status.Error(codes.InvalidArgument, "invalid signed route stage observation")
	}
	if sample.Observation.Target.Scope != scope {
		return nil, status.Error(codes.PermissionDenied, "route stage scope is not authorized")
	}
	observer, ok := s.writer.(routeStageObserver)
	if !ok {
		return nil, status.Error(codes.Unavailable, "route stage authority is unavailable")
	}
	if err := observer.RecordRouteStageObservation(ctx, sample); err != nil {
		return nil, routeStageFailure(err)
	}
	return &v1.RecordRouteStageObservationResponse{}, nil
}

func routeStageFailure(err error) error {
	if errors.Is(err, domain.ErrRouteStagePermit) || errors.Is(err, domain.ErrRouteStageReceipt) || errors.Is(err, domain.ErrRouteStageObservation) {
		return status.Error(codes.FailedPrecondition, "route stage verification failed")
	}
	return status.Error(codes.Unavailable, "route stage authority is unavailable")
}

func (s *RoutedReceiptService) ClaimRouteStageGuardObservation(ctx context.Context, request *v1.ClaimRouteStageGuardObservationRequest) (*v1.ClaimRouteStageGuardObservationResponse, error) {
	scope, err := s.nodeScope(ctx)
	if err != nil {
		return nil, err
	}
	var proof domain.SignedRouteStageReceipt
	if !decodeCanonicalNodeMessage(request.GetSignedActivationReceipt(), &proof, routeStageMessageLimit) {
		return nil, status.Error(codes.InvalidArgument, "invalid signed activation receipt")
	}
	permit := proof.Receipt.Permit
	if !permit.Valid() || permit.Target.Platform != "linux" || permit.Target.Stage != domain.ActivateIngress {
		return nil, status.Error(codes.InvalidArgument, "invalid signed activation receipt")
	}
	if permit.Target.Scope != scope {
		return nil, status.Error(codes.PermissionDenied, "route stage scope is not authorized")
	}
	observer, ok := s.writer.(routeStageGuardObserver)
	if !ok {
		return nil, status.Error(codes.Unavailable, "route stage authority is unavailable")
	}
	raw, err := observer.ClaimRouteStageGuardObservation(ctx, proof)
	if err != nil {
		return nil, routeStageFailure(err)
	}
	return &v1.ClaimRouteStageGuardObservationResponse{Artifact: raw}, nil
}

func (s *RoutedReceiptService) RecordRouteStageGuardObservation(ctx context.Context, request *v1.RecordRouteStageGuardObservationRequest) (*v1.RecordRouteStageGuardObservationResponse, error) {
	scope, err := s.nodeScope(ctx)
	if err != nil {
		return nil, err
	}
	var sample domain.SignedRouteStageGuardObservation
	if !decodeCanonicalNodeMessage(request.GetSignedObservation(), &sample, routeStageSampleLimit) || !sample.Observation.Valid() {
		return nil, status.Error(codes.InvalidArgument, "invalid signed guard observation")
	}
	if sample.Observation.Protection.Scope != scope {
		return nil, status.Error(codes.PermissionDenied, "route stage scope is not authorized")
	}
	observer, ok := s.writer.(routeStageGuardObserver)
	if !ok {
		return nil, status.Error(codes.Unavailable, "route stage authority is unavailable")
	}
	if err := observer.RecordRouteStageGuardObservation(ctx, sample); err != nil {
		return nil, routeStageFailure(err)
	}
	return &v1.RecordRouteStageGuardObservationResponse{}, nil
}

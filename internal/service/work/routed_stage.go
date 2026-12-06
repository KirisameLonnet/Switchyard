package work

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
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

type routeStageReceiptRecovery interface {
	PrepareRouteStageReceiptRecovery(context.Context, domain.SignedRouteStageReceipt) (domain.RouteStagePermit, error)
}

type routeStageObserver interface {
	ClaimRouteStageObservation(context.Context, domain.SignedRouteStageReceipt) ([]byte, error)
	RecordRouteStageObservation(context.Context, domain.SignedRouteStageObservation) error
}

type routeStageConflictRecorder interface {
	RecordRouteStageConflict(context.Context, domain.SignedRouteStageConflict) error
}

type routeStageGuardObserver interface {
	ClaimRouteStageGuardObservation(context.Context, domain.SignedRouteStageReceipt) ([]byte, error)
	RecordRouteStageGuardObservation(context.Context, domain.SignedRouteStageGuardObservation) error
}

type routeStageReader interface {
	CurrentRouteStage(context.Context, domain.NodeRecoveryScope, domain.NativeStage) (domain.RouteStageCurrent, error)
}

func (s *RoutedReceiptService) routeStageContext(ctx context.Context) (domain.NodeRecoveryScope, RoutedReceiptWriter, error) {
	if s.enrolledStage != nil {
		return s.enrolledStage(ctx)
	}
	scope, err := s.nodeScope(ctx)
	if err != nil || s.staticStage == nil {
		return scope, s.writer, err
	}
	writer, err := s.staticStage(ctx, scope)
	return scope, writer, routeStageAdmissionError(err)
}

func routeStageAdmissionError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, domain.ErrRouteStageNotIssued):
		return status.Error(codes.NotFound, "no current route stage")
	case errors.Is(err, domain.ErrNodeEnrollmentDenied):
		return status.Error(codes.PermissionDenied, "node credential does not authorize this stage")
	default:
		return routeStageFailure(err)
	}
}

func sanitizeWorkLogValue(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || !utf8.ValidString(value) || strings.ContainsFunc(value, unicode.IsControl) {
		return ""
	}
	if len(value) > 128 {
		return value[:128]
	}
	return value
}

func formatWorkStageScope(scope domain.NodeRecoveryScope, stage domain.NativeStage) string {
	var parts []string
	if tenant := sanitizeWorkLogValue(scope.TenantID); tenant != "" {
		parts = append(parts, "tenant="+tenant)
	}
	if node := sanitizeWorkLogValue(scope.NodeID); node != "" {
		parts = append(parts, "node="+node)
	}
	if ns := sanitizeWorkLogValue(scope.NamespaceID); ns != "" {
		parts = append(parts, "namespace="+ns)
	}
	if st := sanitizeWorkLogValue(string(stage)); st != "" {
		parts = append(parts, "stage="+st)
	}
	if len(parts) == 0 {
		return "unknown"
	}
	return strings.Join(parts, "/")
}

func (s *RoutedReceiptService) ClaimRouteStage(ctx context.Context, request *v1.ClaimRouteStageRequest) (response *v1.ClaimRouteStageResponse, resultErr error) {
	start := time.Now()
	branch := "node-admission"
	var logScope domain.NodeRecoveryScope
	var logStage domain.NativeStage
	var logOperationID string
	defer func() {
		if resultErr != nil {
			grpcCode := status.Code(resultErr).String()
			slog.WarnContext(ctx, "route stage authorization rejected",
				"code", grpcCode,
				"reason", branch,
				"branch", branch,
				"scope", formatWorkStageScope(logScope, logStage),
				"operationId", sanitizeWorkLogValue(logOperationID),
				"error_type", fmt.Sprintf("%T", resultErr),
				"grpc_code", grpcCode,
				"duration_ms", time.Since(start).Milliseconds())
		}
	}()
	scope, writer, err := s.routeStageContext(ctx)
	logScope = scope
	if err != nil {
		return nil, err
	}
	branch = "permit-validation"
	var permit domain.RouteStagePermit
	if !decodeCanonicalNodeMessage(request.GetPermit(), &permit, routeStageMessageLimit) || !permit.Valid() {
		return nil, status.Error(codes.InvalidArgument, "invalid route stage permit")
	}
	logStage = permit.Target.Stage
	logOperationID = permit.OperationID
	branch = "authenticated-scope"
	if permit.Target.Scope != scope {
		return nil, status.Error(codes.PermissionDenied, "route stage scope is not authorized")
	}
	branch = "authority-availability"
	authority, ok := writer.(routeStageAuthority)
	if !ok {
		return nil, status.Error(codes.Unavailable, "route stage authority is unavailable")
	}
	branch = "authority-claim"
	artifact, err := authority.ClaimRouteStage(ctx, permit)
	if err != nil {
		return nil, routeStageFailure(err)
	}
	return &v1.ClaimRouteStageResponse{Artifact: artifact}, nil
}

func (s *RoutedReceiptService) RecordRouteStageReceipt(ctx context.Context, request *v1.RecordRouteStageReceiptRequest) (*v1.RecordRouteStageReceiptResponse, error) {
	scope, writer, err := s.routeStageContext(ctx)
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
	authority, ok := writer.(routeStageAuthority)
	if !ok {
		return nil, status.Error(codes.Unavailable, "route stage authority is unavailable")
	}
	if err := authority.RecordRouteStageReceipt(ctx, receipt); err != nil {
		permit := receipt.Receipt.Permit
		slog.WarnContext(ctx, "route stage receipt was rejected", "node", scope.NodeID, "stage", permit.Target.Stage,
			"operation", permit.OperationID, "error", err)
		if errors.Is(err, domain.ErrPFActivationFailureSuperseded) {
			outcome, detailErr := status.New(codes.Aborted, "PF activation failure attempt was superseded").
				WithDetails(&errdetails.ErrorInfo{Domain: "switchyard", Reason: domain.PFActivationFailureSupersededReason})
			if detailErr == nil {
				return nil, outcome.Err()
			}
		}
		return nil, routeStageFailure(err)
	}
	return &v1.RecordRouteStageReceiptResponse{}, nil
}

func (s *RoutedReceiptService) PrepareRouteStageReceiptRecovery(ctx context.Context, request *v1.PrepareRouteStageReceiptRecoveryRequest) (*v1.PrepareRouteStageReceiptRecoveryResponse, error) {
	scope, writer, err := s.routeStageContext(ctx)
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
	authority, ok := writer.(routeStageReceiptRecovery)
	if !ok {
		return nil, status.Error(codes.Unavailable, "route stage authority is unavailable")
	}
	permit, err := authority.PrepareRouteStageReceiptRecovery(ctx, proof)
	if err != nil {
		return nil, routeStageFailure(err)
	}
	raw, err := json.Marshal(permit)
	if err != nil || len(raw) > routeStageMessageLimit {
		return nil, routeStageFailure(domain.ErrRouteStagePermit)
	}
	return &v1.PrepareRouteStageReceiptRecoveryResponse{Permit: raw}, nil
}

func (s *RoutedReceiptService) CurrentRouteStage(ctx context.Context, request *v1.CurrentRouteStageRequest) (*v1.CurrentRouteStageResponse, error) {
	scope, writer, err := s.routeStageContext(ctx)
	if err != nil {
		return nil, err
	}
	stage := domain.NativeStage(request.GetStage())
	if !stage.IsRouteStage() {
		return nil, status.Error(codes.InvalidArgument, "invalid native route stage")
	}
	reader, ok := writer.(routeStageReader)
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
	scope, writer, err := s.routeStageContext(ctx)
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
	observer, ok := writer.(routeStageObserver)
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
	scope, writer, err := s.routeStageContext(ctx)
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
	observer, ok := writer.(routeStageObserver)
	if !ok {
		return nil, status.Error(codes.Unavailable, "route stage authority is unavailable")
	}
	if err := observer.RecordRouteStageObservation(ctx, sample); err != nil {
		return nil, routeStageFailure(err)
	}
	return &v1.RecordRouteStageObservationResponse{}, nil
}

func (s *RoutedReceiptService) RecordRouteStageConflict(ctx context.Context, request *v1.RecordRouteStageConflictRequest) (*v1.RecordRouteStageConflictResponse, error) {
	scope, writer, err := s.routeStageContext(ctx)
	if err != nil {
		return nil, err
	}
	var conflict domain.SignedRouteStageConflict
	if !decodeCanonicalNodeMessage(request.GetSignedConflict(), &conflict, routeStageSampleLimit) || !conflict.Observation.Valid() {
		return nil, status.Error(codes.InvalidArgument, "invalid signed route stage conflict")
	}
	if conflict.Observation.Target.Scope != scope {
		return nil, status.Error(codes.PermissionDenied, "route stage conflict scope is not authorized")
	}
	recorder, ok := writer.(routeStageConflictRecorder)
	if !ok {
		return nil, status.Error(codes.Unavailable, "route stage conflict authority is unavailable")
	}
	if err := recorder.RecordRouteStageConflict(ctx, conflict); err != nil {
		return nil, routeStageFailure(err)
	}
	return &v1.RecordRouteStageConflictResponse{}, nil
}

func routeStageFailure(err error) error {
	if errors.Is(err, domain.ErrRouteStagePermit) || errors.Is(err, domain.ErrRouteStageReceipt) ||
		errors.Is(err, domain.ErrRouteStageObservation) || errors.Is(err, domain.ErrRouteStageConflict) {
		return status.Error(codes.FailedPrecondition, "route stage verification failed")
	}
	return status.Error(codes.Unavailable, "route stage authority is unavailable")
}

func (s *RoutedReceiptService) ClaimRouteStageGuardObservation(ctx context.Context, request *v1.ClaimRouteStageGuardObservationRequest) (*v1.ClaimRouteStageGuardObservationResponse, error) {
	scope, writer, err := s.routeStageContext(ctx)
	if err != nil {
		return nil, err
	}
	var proof domain.SignedRouteStageReceipt
	if !decodeCanonicalNodeMessage(request.GetSignedActivationReceipt(), &proof, routeStageMessageLimit) {
		return nil, status.Error(codes.InvalidArgument, "invalid signed activation receipt")
	}
	permit := proof.Receipt.Permit
	if !permit.Valid() || !permit.Target.SupportsRouteGuard() || permit.Target.Stage != domain.ActivateIngress {
		return nil, status.Error(codes.InvalidArgument, "invalid signed activation receipt")
	}
	if permit.Target.Scope != scope {
		return nil, status.Error(codes.PermissionDenied, "route stage scope is not authorized")
	}
	observer, ok := writer.(routeStageGuardObserver)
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
	scope, writer, err := s.routeStageContext(ctx)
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
	observer, ok := writer.(routeStageGuardObserver)
	if !ok {
		return nil, status.Error(codes.Unavailable, "route stage authority is unavailable")
	}
	if err := observer.RecordRouteStageGuardObservation(ctx, sample); err != nil {
		return nil, routeStageFailure(err)
	}
	return &v1.RecordRouteStageGuardObservationResponse{}, nil
}

package work

import (
	"context"
	"errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

func (s *EnrolledPolicyPreparationService) PollEnrolledDevicePolicyInstall(ctx context.Context,
	request *v1.PollEnrolledDevicePolicyInstallRequest,
) (*v1.PollEnrolledDevicePolicyInstallResponse, error) {
	scope, certificate, err := s.identity(ctx)
	if err != nil {
		return nil, err
	}
	resource, operation := request.GetResourceId(), request.GetOperationId()
	if !validID(resource) || operation != "" && !validID(operation) {
		return nil, status.Error(codes.InvalidArgument, "invalid enrolled installation request")
	}
	assignment, err := s.writer.PollEnrolledDevicePolicyInstall(ctx, scope, certificate, resource, operation)
	if err != nil {
		return nil, enrolledExecutionError(err)
	}
	if len(assignment) > domain.EnrolledPolicyAssignmentLimit {
		return nil, status.Error(codes.Unavailable, "node installation unavailable")
	}
	return &v1.PollEnrolledDevicePolicyInstallResponse{Assignment: assignment}, nil
}

func (s *EnrolledPolicyPreparationService) RecordOPNsenseReceipt(ctx context.Context,
	request *v1.RecordOPNsenseReceiptRequest,
) (*v1.RecordOPNsenseReceiptResponse, error) {
	scope, certificate, err := s.identity(ctx)
	if err != nil {
		return nil, err
	}
	var proof domain.SignedOPNsenseInstallation
	if !decodeRoutedObservation(request.GetSignedReceipt(), &proof) {
		return nil, status.Error(codes.InvalidArgument, "invalid signed OPNsense receipt")
	}
	if err := s.writer.RecordEnrolledOPNsenseInstallation(ctx, scope, certificate, proof); err != nil {
		return nil, enrolledExecutionError(err)
	}
	return &v1.RecordOPNsenseReceiptResponse{}, nil
}

func (s *EnrolledPolicyPreparationService) RecordOPNsenseReadiness(ctx context.Context,
	request *v1.RecordOPNsenseReadinessRequest,
) (*v1.RecordOPNsenseReadinessResponse, error) {
	scope, certificate, err := s.identity(ctx)
	if err != nil {
		return nil, err
	}
	var proof domain.SignedOPNsenseReadiness
	if !decodeRoutedObservation(request.GetSignedObservation(), &proof) {
		return nil, status.Error(codes.InvalidArgument, "invalid signed OPNsense readiness")
	}
	if err := s.writer.RecordEnrolledOPNsenseReadiness(ctx, scope, certificate, proof); err != nil {
		return nil, enrolledExecutionError(err)
	}
	return &v1.RecordOPNsenseReadinessResponse{}, nil
}

func (s *EnrolledPolicyPreparationService) RecordOPNsenseConflict(ctx context.Context,
	request *v1.RecordOPNsenseConflictRequest,
) (*v1.RecordOPNsenseConflictResponse, error) {
	scope, certificate, err := s.identity(ctx)
	if err != nil {
		return nil, err
	}
	var proof domain.SignedOPNsenseConflict
	if !decodeRoutedObservation(request.GetSignedConflict(), &proof) {
		return nil, status.Error(codes.InvalidArgument, "invalid signed OPNsense conflict")
	}
	if err := s.writer.RecordEnrolledOPNsenseConflict(ctx, scope, certificate, proof); err != nil {
		return nil, enrolledExecutionError(err)
	}
	return &v1.RecordOPNsenseConflictResponse{}, nil
}

func enrolledExecutionError(err error) error {
	switch {
	case errors.Is(err, domain.ErrNodeEnrollmentDenied):
		return status.Error(codes.PermissionDenied, "node credential does not authorize this installation")
	case errors.Is(err, domain.ErrOPNsenseReceipt), errors.Is(err, domain.ErrOPNsenseReadiness), errors.Is(err, domain.ErrOPNsenseConflict),
		errors.Is(err, domain.ErrOpenWrtRoutedReceipt), errors.Is(err, domain.ErrOpenWrtPolicyReadiness):
		return status.Error(codes.FailedPrecondition, "node installation report no longer applies")
	default:
		return status.Error(codes.Unavailable, "node installation unavailable")
	}
}

func (s *EnrolledPolicyPreparationService) RecordOpenWrtRoutedReceipt(ctx context.Context,
	request *v1.RecordOpenWrtRoutedReceiptRequest,
) (*v1.RecordOpenWrtRoutedReceiptResponse, error) {
	scope, certificate, err := s.identity(ctx)
	if err != nil {
		return nil, err
	}
	var proof domain.SignedOpenWrtRoutedInstallation
	if !decodeRoutedObservation(request.GetSignedReceipt(), &proof) {
		return nil, status.Error(codes.InvalidArgument, "invalid signed OpenWrt receipt")
	}
	if err := s.writer.RecordEnrolledOpenWrtRoutedInstallation(ctx, scope, certificate, proof); err != nil {
		return nil, enrolledExecutionError(err)
	}
	return &v1.RecordOpenWrtRoutedReceiptResponse{}, nil
}

func (s *EnrolledPolicyPreparationService) RecordOpenWrtPolicyReadiness(ctx context.Context,
	request *v1.RecordOpenWrtPolicyReadinessRequest,
) (*v1.RecordOpenWrtPolicyReadinessResponse, error) {
	scope, certificate, err := s.identity(ctx)
	if err != nil {
		return nil, err
	}
	var proof domain.SignedOpenWrtPolicyReadiness
	if !decodeRoutedObservation(request.GetSignedObservation(), &proof) {
		return nil, status.Error(codes.InvalidArgument, "invalid signed OpenWrt readiness")
	}
	if err := s.writer.RecordEnrolledOpenWrtPolicyReadiness(ctx, scope, certificate, proof); err != nil {
		return nil, enrolledExecutionError(err)
	}
	return &v1.RecordOpenWrtPolicyReadinessResponse{}, nil
}

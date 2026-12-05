package work

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type enrolledPolicyPreparationAuthenticator interface {
	AuthenticateNativeNode(context.Context) (domain.NodeRecoveryScope, string, error)
}

type enrolledPolicyPreparationWriter interface {
	PollEnrolledPolicyPreparation(context.Context, domain.NodeRecoveryScope, string, string) (*domain.PolicyPreparationJob, error)
	ReportEnrolledPolicyPreparation(context.Context, domain.NodeRecoveryScope, string, domain.SignedPolicyPreparationResult) error
	PollEnrolledDevicePolicyTargetRegistration(context.Context, domain.NodeRecoveryScope, string, string) (*domain.DevicePolicyTargetChallenge, error)
	ReportEnrolledDevicePolicyTargetRegistration(context.Context, domain.NodeRecoveryScope, string, domain.SignedDevicePolicyTargetResult) error
	PollEnrolledDevicePolicyInstall(context.Context, domain.NodeRecoveryScope, string, string, string) ([]byte, error)
	RecordEnrolledOPNsenseInstallation(context.Context, domain.NodeRecoveryScope, string, domain.SignedOPNsenseInstallation) error
	RecordEnrolledOPNsenseReadiness(context.Context, domain.NodeRecoveryScope, string, domain.SignedOPNsenseReadiness) error
	RecordEnrolledOPNsenseConflict(context.Context, domain.NodeRecoveryScope, string, domain.SignedOPNsenseConflict) error
	RecordEnrolledOpenWrtRoutedInstallation(context.Context, domain.NodeRecoveryScope, string, domain.SignedOpenWrtRoutedInstallation) error
	RecordEnrolledOpenWrtPolicyReadiness(context.Context, domain.NodeRecoveryScope, string, domain.SignedOpenWrtPolicyReadiness) error
	ClaimPFScopeRetirementPeer(context.Context, domain.NodeRecoveryScope, string, *domain.PFScopeRetirementPeerPermit) (domain.PFScopeRetirementPeer, domain.PFScopeRetirementPeerPermit, error)
	RecordPFScopeRetirementPeer(context.Context, domain.NodeRecoveryScope, string, domain.SignedPFScopeRetirementPeerReadback) error
}

// EnrolledPolicyPreparationService lives on the enrolled-node mTLS listener.
// It serves node-local preparation, scoped assignment and signed reports.
type EnrolledPolicyPreparationService struct {
	*RoutedReceiptService
	auth   enrolledPolicyPreparationAuthenticator
	writer enrolledPolicyPreparationWriter
}

func NewEnrolledPolicyPreparationService(auth enrolledPolicyPreparationAuthenticator, writer enrolledPolicyPreparationWriter,
	stageWriter func(context.Context, domain.NodeRecoveryScope, string) (RoutedReceiptWriter, error),
) *EnrolledPolicyPreparationService {
	service := &EnrolledPolicyPreparationService{auth: auth, writer: writer, RoutedReceiptService: &RoutedReceiptService{}}
	service.RoutedReceiptService.enrolledStage = func(ctx context.Context) (domain.NodeRecoveryScope, RoutedReceiptWriter, error) {
		scope, certificate, err := service.identity(ctx)
		if err != nil {
			return scope, nil, err
		}
		if stageWriter == nil {
			return scope, nil, status.Error(codes.Unimplemented, "enrolled route stages unavailable")
		}
		writer, err := stageWriter(ctx, scope, certificate)
		return scope, writer, routeStageAdmissionError(err)
	}
	return service
}

func (s *EnrolledPolicyPreparationService) identity(ctx context.Context) (domain.NodeRecoveryScope, string, error) {
	var empty domain.NodeRecoveryScope
	if s == nil || s.auth == nil || s.writer == nil {
		return empty, "", status.Error(codes.Unavailable, "node preparation unavailable")
	}
	scope, principal, err := s.auth.AuthenticateNativeNode(ctx)
	if err != nil {
		return empty, "", err
	}
	digest, known := strings.CutPrefix(principal, "mtls:v1:")
	raw, decodeErr := hex.DecodeString(digest)
	if !known || decodeErr != nil || len(raw) != 32 || digest != strings.ToLower(digest) {
		return empty, "", status.Error(codes.PermissionDenied, "node certificate is not authorized")
	}
	return scope, digest, nil
}

func enrolledPreparationError(err error) error {
	switch {
	case errors.Is(err, domain.ErrNodeEnrollmentDenied), errors.Is(err, controller.ErrForbidden):
		return status.Error(codes.PermissionDenied, "node credential no longer authorizes this preparation")
	case errors.Is(err, domain.ErrPolicyPreparation), errors.Is(err, domain.ErrDevicePolicyTargetProof):
		return status.Error(codes.FailedPrecondition, "preparation result no longer applies")
	default:
		return status.Error(codes.Unavailable, "node preparation unavailable")
	}
}

func (s *EnrolledPolicyPreparationService) PollPolicyPreparation(ctx context.Context, request *v1.PollPolicyPreparationRequest) (*v1.PollPolicyPreparationResponse, error) {
	scope, certificate, err := s.identity(ctx)
	if err != nil {
		return nil, err
	}
	if !validID(request.GetResourceId()) {
		return nil, status.Error(codes.InvalidArgument, "resource is required")
	}
	job, err := s.writer.PollEnrolledPolicyPreparation(ctx, scope, request.GetResourceId(), certificate)
	if err != nil {
		return nil, enrolledPreparationError(err)
	}
	if job == nil {
		return &v1.PollPolicyPreparationResponse{}, nil
	}
	raw, err := json.Marshal(job)
	if err != nil || len(raw) > domain.PolicyPreparationPayloadLimit {
		return nil, status.Error(codes.Unavailable, "node preparation unavailable")
	}
	return &v1.PollPolicyPreparationResponse{Job: raw}, nil
}

func (s *EnrolledPolicyPreparationService) ReportPolicyPreparation(ctx context.Context, request *v1.ReportPolicyPreparationRequest) (*v1.ReportPolicyPreparationResponse, error) {
	scope, certificate, err := s.identity(ctx)
	if err != nil {
		return nil, err
	}
	var proof domain.SignedPolicyPreparationResult
	if !decodeCanonicalNodeMessage(request.GetSignedResult(), &proof, domain.PolicyPreparationPayloadLimit) {
		return nil, status.Error(codes.InvalidArgument, "invalid preparation result")
	}
	if err := s.writer.ReportEnrolledPolicyPreparation(ctx, scope, certificate, proof); err != nil {
		return nil, enrolledPreparationError(err)
	}
	return &v1.ReportPolicyPreparationResponse{}, nil
}

func (s *EnrolledPolicyPreparationService) PollDevicePolicyTarget(ctx context.Context, request *v1.PollDevicePolicyTargetRequest) (*v1.PollDevicePolicyTargetResponse, error) {
	scope, certificate, err := s.identity(ctx)
	if err != nil {
		return nil, err
	}
	if !validID(request.GetResourceId()) {
		return nil, status.Error(codes.InvalidArgument, "resource is required")
	}
	challenge, err := s.writer.PollEnrolledDevicePolicyTargetRegistration(ctx, scope, request.GetResourceId(), certificate)
	if err != nil {
		return nil, enrolledPreparationError(err)
	}
	if challenge == nil {
		return &v1.PollDevicePolicyTargetResponse{}, nil
	}
	raw, err := json.Marshal(challenge)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "node preparation unavailable")
	}
	return &v1.PollDevicePolicyTargetResponse{Challenge: raw}, nil
}

func (s *EnrolledPolicyPreparationService) ReportDevicePolicyTarget(ctx context.Context, request *v1.ReportDevicePolicyTargetRequest) (*v1.ReportDevicePolicyTargetResponse, error) {
	scope, certificate, err := s.identity(ctx)
	if err != nil {
		return nil, err
	}
	var proof domain.SignedDevicePolicyTargetResult
	if !decodeCanonicalNodeMessage(request.GetSignedResult(), &proof, domain.DevicePolicyTargetProofLimit) {
		return nil, status.Error(codes.InvalidArgument, "invalid verification result")
	}
	if proof.Result.Challenge.Scope != scope {
		return nil, status.Error(codes.PermissionDenied, "verification scope is not authorized")
	}
	if err := s.writer.ReportEnrolledDevicePolicyTargetRegistration(ctx, scope, certificate, proof); err != nil {
		return nil, enrolledPreparationError(err)
	}
	return &v1.ReportDevicePolicyTargetResponse{}, nil
}

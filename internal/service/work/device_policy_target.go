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

type deviceTargetWriter interface {
	PollDevicePolicyTargetRegistration(context.Context, domain.NodeRecoveryScope, string) (*domain.DevicePolicyTargetChallenge, error)
	ReportDevicePolicyTargetRegistration(context.Context, domain.NodeRecoveryScope, domain.SignedDevicePolicyTargetResult) error
}

func (s *RoutedReceiptService) PollDevicePolicyTarget(ctx context.Context, in *v1.PollDevicePolicyTargetRequest) (*v1.PollDevicePolicyTargetResponse, error) {
	scope, err := s.nodeScope(ctx)
	if err != nil {
		return nil, err
	}
	writer, ok := s.writer.(deviceTargetWriter)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "device policy verification is not configured")
	}
	if !validID(in.GetResourceId()) {
		return nil, status.Error(codes.InvalidArgument, "deployment resource is required")
	}
	challenge, err := writer.PollDevicePolicyTargetRegistration(ctx, scope, in.ResourceId)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "device policy verification is unavailable")
	}
	if challenge == nil {
		return &v1.PollDevicePolicyTargetResponse{}, nil
	}
	raw, err := json.Marshal(challenge)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "device policy verification is unavailable")
	}
	return &v1.PollDevicePolicyTargetResponse{Challenge: raw}, nil
}

func (s *RoutedReceiptService) ReportDevicePolicyTarget(ctx context.Context, in *v1.ReportDevicePolicyTargetRequest) (*v1.ReportDevicePolicyTargetResponse, error) {
	scope, err := s.nodeScope(ctx)
	if err != nil {
		return nil, err
	}
	writer, ok := s.writer.(deviceTargetWriter)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "device policy verification is not configured")
	}
	var result domain.SignedDevicePolicyTargetResult
	if !decodeCanonicalNodeMessage(in.GetSignedResult(), &result, domain.DevicePolicyTargetProofLimit) {
		return nil, status.Error(codes.InvalidArgument, "invalid verification result")
	}
	if result.Result.Challenge.Scope != scope {
		return nil, status.Error(codes.PermissionDenied, "verification scope is not authorized")
	}
	if err := writer.ReportDevicePolicyTargetRegistration(ctx, scope, result); err != nil {
		if errors.Is(err, domain.ErrDevicePolicyTargetProof) {
			return nil, status.Error(codes.FailedPrecondition, "verification result no longer applies")
		}
		return nil, status.Error(codes.Unavailable, "device policy verification is unavailable")
	}
	return &v1.ReportDevicePolicyTargetResponse{}, nil
}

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

type policyPreparationAuthority interface {
	PollPolicyPreparation(context.Context, domain.NodeRecoveryScope, string) (*domain.PolicyPreparationJob, error)
	ReportPolicyPreparation(context.Context, domain.SignedPolicyPreparationResult) error
}

func (s *RoutedReceiptService) PollPolicyPreparation(ctx context.Context, request *v1.PollPolicyPreparationRequest) (*v1.PollPolicyPreparationResponse, error) {
	scope, err := s.nodeScope(ctx)
	if err != nil {
		return nil, err
	}
	authority, ok := s.writer.(policyPreparationAuthority)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "native policy preparation not configured")
	}
	if !validID(request.GetResourceId()) {
		return nil, status.Error(codes.InvalidArgument, "resource is required")
	}
	job, err := authority.PollPolicyPreparation(ctx, scope, request.GetResourceId())
	if err != nil {
		return nil, status.Error(codes.Unavailable, "native policy preparation unavailable")
	}
	if job == nil {
		return &v1.PollPolicyPreparationResponse{}, nil
	}
	raw, err := json.Marshal(job)
	if err != nil || len(raw) > domain.PolicyPreparationPayloadLimit {
		return nil, status.Error(codes.Unavailable, "native policy preparation unavailable")
	}
	return &v1.PollPolicyPreparationResponse{Job: raw}, nil
}

func (s *RoutedReceiptService) ReportPolicyPreparation(ctx context.Context, request *v1.ReportPolicyPreparationRequest) (*v1.ReportPolicyPreparationResponse, error) {
	scope, err := s.nodeScope(ctx)
	if err != nil {
		return nil, err
	}
	authority, ok := s.writer.(policyPreparationAuthority)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "native policy preparation not configured")
	}
	var proof domain.SignedPolicyPreparationResult
	if !decodeCanonicalNodeMessage(request.GetSignedResult(), &proof, domain.PolicyPreparationPayloadLimit) {
		return nil, status.Error(codes.InvalidArgument, "invalid preparation result")
	}
	if proof.Result.Scope != scope {
		return nil, status.Error(codes.PermissionDenied, "node preparation scope is not authorized")
	}
	if err := authority.ReportPolicyPreparation(ctx, proof); err != nil {
		if errors.Is(err, domain.ErrPolicyPreparation) {
			return nil, status.Error(codes.FailedPrecondition, "preparation result no longer applies")
		}
		return nil, status.Error(codes.Unavailable, "native policy preparation unavailable")
	}
	return &v1.ReportPolicyPreparationResponse{}, nil
}

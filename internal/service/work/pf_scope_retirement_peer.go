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

func (s *EnrolledPolicyPreparationService) ClaimPFScopeRetirementPeer(ctx context.Context, request *v1.ClaimPFScopeRetirementPeerRequest) (*v1.ClaimPFScopeRetirementPeerResponse, error) {
	scope, cert, err := s.identity(ctx)
	if err != nil {
		return nil, err
	}
	var expected *domain.PFScopeRetirementPeerPermit
	if raw := request.GetExpectedPermit(); len(raw) != 0 {
		expected = new(domain.PFScopeRetirementPeerPermit)
		if !decodeRoutedObservation(raw, expected) {
			return nil, status.Error(codes.InvalidArgument, "invalid retirement peer permit")
		}
	}
	peer, permit, err := s.writer.ClaimPFScopeRetirementPeer(ctx, scope, cert, expected)
	if err != nil {
		return nil, pfRetirementPeerError(err)
	}
	peerRaw, err := json.Marshal(peer)
	if err != nil {
		return nil, status.Error(codes.Internal, "retirement peer projection unavailable")
	}
	permitRaw, err := json.Marshal(permit)
	if err != nil {
		return nil, status.Error(codes.Internal, "retirement peer permit unavailable")
	}
	return &v1.ClaimPFScopeRetirementPeerResponse{Peer: peerRaw, Permit: permitRaw}, nil
}

func (s *EnrolledPolicyPreparationService) RecordPFScopeRetirementPeer(ctx context.Context, request *v1.RecordPFScopeRetirementPeerRequest) (*v1.RecordPFScopeRetirementPeerResponse, error) {
	scope, cert, err := s.identity(ctx)
	if err != nil {
		return nil, err
	}
	var signed domain.SignedPFScopeRetirementPeerReadback
	if !decodeRoutedObservation(request.GetSignedReadback(), &signed) {
		return nil, status.Error(codes.InvalidArgument, "invalid retirement peer readback")
	}
	if err := s.writer.RecordPFScopeRetirementPeer(ctx, scope, cert, signed); err != nil {
		return nil, pfRetirementPeerError(err)
	}
	return &v1.RecordPFScopeRetirementPeerResponse{}, nil
}

func pfRetirementPeerError(err error) error {
	switch {
	case errors.Is(err, domain.ErrRouteStageNotIssued):
		return status.Error(codes.NotFound, "no active retirement for this node")
	case errors.Is(err, domain.ErrNodeEnrollmentDenied):
		return status.Error(codes.PermissionDenied, "retirement peer is not authorized")
	case errors.Is(err, domain.ErrRouteStagePermit), errors.Is(err, domain.ErrRouteStageReceipt):
		return status.Error(codes.FailedPrecondition, "retirement peer proof or current phase changed")
	default:
		return status.Error(codes.Unavailable, "retirement peer authority unavailable")
	}
}

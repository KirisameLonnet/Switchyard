package nativeimport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type NodeAuthenticator interface {
	AuthenticateNativeNode(context.Context) (domain.NodeRecoveryScope, string, error)
}

type Node struct {
	v1.UnimplementedNativePolicyImportNodeServiceServer
	broker *Broker
	auth   NodeAuthenticator
}

func NewNode(broker *Broker, auth NodeAuthenticator) (*Node, error) {
	if broker == nil || auth == nil {
		return nil, controller.ErrServiceNotConfigured
	}
	return &Node{broker: broker, auth: auth}, nil
}

func (s *Node) PollNativePolicyImport(ctx context.Context, req *v1.PollNativePolicyImportRequest) (*v1.PollNativePolicyImportResponse, error) {
	scope, certificate, err := s.auth.AuthenticateNativeNode(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil || len(req.ProtoReflect().GetUnknown()) != 0 || len(req.AvailableSources) > 256 {
		return nil, status.Error(codes.InvalidArgument, "invalid source advertisement")
	}
	var formats []string
	if json.Unmarshal(req.AvailableSources, &formats) != nil || len(formats) > 3 || formats == nil {
		return nil, status.Error(codes.InvalidArgument, "invalid source advertisement")
	}
	for i, format := range formats {
		if !compiler.NativeImportSourceID(format) || i > 0 && formats[i-1] >= format {
			return nil, status.Error(codes.InvalidArgument, "invalid source advertisement")
		}
	}
	canonical, _ := json.Marshal(formats)
	if !bytes.Equal(canonical, req.AvailableSources) {
		return nil, status.Error(codes.InvalidArgument, "invalid source advertisement")
	}
	task, err := s.broker.claimFor(ctx, scope, certificate, formats)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "native inspection queue unavailable")
	}
	return &v1.PollNativePolicyImportResponse{JobJson: task}, nil
}

func (s *Node) ReportNativePolicyImport(ctx context.Context, req *v1.ReportNativePolicyImportRequest) (*v1.ReportNativePolicyImportResponse, error) {
	scope, certificate, err := s.auth.AuthenticateNativeNode(ctx)
	if err != nil {
		return nil, err
	}
	var result compiler.NativeImportResult
	if req == nil || len(req.ProtoReflect().GetUnknown()) != 0 || len(req.ResultJson) == 0 ||
		len(req.ResultJson) > compiler.MaxNativeImportTransferBytes || json.Unmarshal(req.ResultJson, &result) != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid native policy result")
	}
	switch err := s.broker.reportFor(ctx, scope, certificate, result, req.ResultJson); {
	case errors.Is(err, errNotFound):
		return nil, status.Error(codes.NotFound, "native inspection is unavailable")
	case errors.Is(err, errStale):
		return nil, status.Error(codes.FailedPrecondition, "native inspection result changed")
	case errors.Is(err, errUnavailable):
		return nil, status.Error(codes.Unavailable, "native inspection queue unavailable")
	case err != nil:
		return nil, status.Error(codes.InvalidArgument, "invalid native policy result")
	default:
		return &v1.ReportNativePolicyImportResponse{}, nil
	}
}

package binding

import (
	"context"
	"fmt"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
	v1 "switchyard/api/switchyard/v1"
)

type grpcAdapter struct {
	v1.UnimplementedRoleBindingServiceServer
	service *Service
}

func (a *grpcAdapter) BatchGetRoleBindings(ctx context.Context, in *v1.BatchGetRoleBindingsRequest) (*v1.BatchGetRoleBindingsResponse, error) {
	return a.service.batchGet(ctx, in)
}

func (a *grpcAdapter) GetRoleBinding(ctx context.Context, in *v1.GetRoleBindingRequest) (*v1.GetRoleBindingResponse, error) {
	return a.service.get(ctx, in)
}
func (a *grpcAdapter) PreviewRoleBinding(ctx context.Context, in *v1.PreviewRoleBindingRequest) (*v1.PreviewRoleBindingResponse, error) {
	return a.service.preview(ctx, in)
}
func (a *grpcAdapter) SubmitRoleBinding(ctx context.Context, in *v1.SubmitRoleBindingRequest) (*v1.SubmitRoleBindingResponse, error) {
	return a.service.submit(ctx, in)
}

// Registration requires a server codec that calls DecodeGRPCRequest and a
// bounded listener; production assembly shares the existing release listener.
func RegisterGRPC(registrar grpc.ServiceRegistrar, service *Service) error {
	if nilValue(registrar) || service == nil || nilValue(service.auth) || nilValue(service.operations) || service.slots == nil {
		return fmt.Errorf("configured binding service is required")
	}
	v1.RegisterRoleBindingServiceServer(registrar, &grpcAdapter{service: service})
	return nil
}

type Codec struct{}

func (Codec) Name() string { return "proto" }
func (Codec) Marshal(value any) ([]byte, error) {
	message, ok := value.(proto.Message)
	if !ok {
		return nil, fmt.Errorf("invalid binding response")
	}
	return proto.Marshal(message)
}
func (Codec) Unmarshal(raw []byte, value any) error { return DecodeGRPCRequest(raw, value) }

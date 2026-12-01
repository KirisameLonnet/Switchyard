package egress

import (
	"context"
	"fmt"

	"google.golang.org/grpc"
	v1 "switchyard/api/switchyard/v1"
)

type grpcAdapter struct {
	v1.UnimplementedEgressTargetServiceServer
	service *Service
}

func (a *grpcAdapter) GetEgressTarget(ctx context.Context, in *v1.GetEgressTargetRequest) (*v1.GetEgressTargetResponse, error) {
	return a.service.get(ctx, in)
}
func (a *grpcAdapter) PreviewEgressTarget(ctx context.Context, in *v1.PreviewEgressTargetRequest) (*v1.PreviewEgressTargetResponse, error) {
	return a.service.preview(ctx, in)
}
func (a *grpcAdapter) SubmitEgressTarget(ctx context.Context, in *v1.SubmitEgressTargetRequest) (*v1.SubmitEgressTargetResponse, error) {
	return a.service.submit(ctx, in)
}

// The bounded listener must dispatch these request types through our strict
// original-wire decoder, before protobuf merges duplicate fields or oneofs.
func RegisterGRPC(registrar grpc.ServiceRegistrar, service *Service) error {
	if nilValue(registrar) || service == nil || nilValue(service.auth) || nilValue(service.operations) || service.slots == nil {
		return fmt.Errorf("configured egress target service is required")
	}
	v1.RegisterEgressTargetServiceServer(registrar, &grpcAdapter{service: service})
	return nil
}

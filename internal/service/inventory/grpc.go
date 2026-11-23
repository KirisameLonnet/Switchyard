package inventory

import (
	"context"
	"fmt"

	"google.golang.org/grpc"

	v1 "switchyard/api/switchyard/v1"
)

type grpcAdapter struct {
	v1.UnimplementedInventoryServiceServer
	service *Service
}

func (a *grpcAdapter) GetIngressSubject(ctx context.Context, req *v1.GetIngressSubjectRequest) (*v1.GetIngressSubjectResponse, error) {
	return a.service.getIngressSubject(ctx, req)
}

// RegisterGRPC binds the generated gRPC protocol to the configured service.
func RegisterGRPC(registrar grpc.ServiceRegistrar, service *Service) error {
	if isNil(registrar) || service == nil || isNil(service.authenticator) || isNil(service.authorizer) || isNil(service.reader) {
		return fmt.Errorf("gRPC registrar and configured inventory service are required")
	}
	v1.RegisterInventoryServiceServer(registrar, &grpcAdapter{service: service})
	return nil
}

package objects

import (
	"context"
	"fmt"

	"google.golang.org/grpc"
	v1 "switchyard/api/switchyard/v1"
)

type grpcAdapter struct {
	v1.UnimplementedObjectLibraryServiceServer
	service *Service
}

func (a *grpcAdapter) GetObjectLibrarySources(ctx context.Context, in *v1.GetObjectLibrarySourcesRequest) (*v1.GetObjectLibrarySourcesResponse, error) {
	return a.service.sources(ctx, in)
}

func (a *grpcAdapter) GetObjectLibrary(ctx context.Context, in *v1.GetObjectLibraryRequest) (*v1.GetObjectLibraryResponse, error) {
	return a.service.get(ctx, in)
}
func (a *grpcAdapter) PreviewObjectLibrary(ctx context.Context, in *v1.PreviewObjectLibraryRequest) (*v1.PreviewObjectLibraryResponse, error) {
	return a.service.preview(ctx, in)
}
func (a *grpcAdapter) SubmitObjectLibrary(ctx context.Context, in *v1.SubmitObjectLibraryRequest) (*v1.SubmitObjectLibraryResponse, error) {
	return a.service.submit(ctx, in)
}

// The bounded listener must dispatch these request types through our strict
// original-wire decoder, before protobuf merges duplicate fields or oneofs.
func RegisterGRPC(registrar grpc.ServiceRegistrar, service *Service) error {
	if nilValue(registrar) || service == nil || nilValue(service.auth) || nilValue(service.operations) || service.slots == nil {
		return fmt.Errorf("configured object library service is required")
	}
	v1.RegisterObjectLibraryServiceServer(registrar, &grpcAdapter{service: service})
	return nil
}

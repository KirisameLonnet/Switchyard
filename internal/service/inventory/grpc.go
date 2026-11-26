package inventory

import (
	"context"
	"fmt"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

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
	if isNil(registrar) || !service.configured() {
		return fmt.Errorf("gRPC registrar and configured inventory service are required")
	}
	v1.RegisterInventoryServiceServer(registrar, &grpcAdapter{service: service})
	return nil
}

// NewGRPCServer binds inventory on a dedicated bounded listener.
func NewGRPCServer(service *Service, creds credentials.TransportCredentials) (*grpc.Server, error) {
	if !service.configured() || isNil(creds) {
		return nil, fmt.Errorf("configured inventory service and credentials are required")
	}
	server := grpc.NewServer(grpc.Creds(creds), grpc.MaxRecvMsgSize(4<<10), grpc.MaxSendMsgSize(16<<10), grpc.ForceServerCodec(subjectCodec{}))
	if err := RegisterGRPC(server, service); err != nil {
		return nil, err
	}
	return server, nil
}

type subjectCodec struct{}

func (subjectCodec) Name() string { return "proto" }

func (subjectCodec) Marshal(value any) ([]byte, error) {
	response, ok := value.(*v1.GetIngressSubjectResponse)
	if !ok {
		return nil, fmt.Errorf("invalid inventory response")
	}
	return proto.Marshal(response)
}

func (subjectCodec) Unmarshal(raw []byte, value any) error {
	request, ok := value.(*v1.GetIngressSubjectRequest)
	if !ok || !validSubjectWire(raw) {
		return fmt.Errorf("invalid inventory request")
	}
	return proto.Unmarshal(raw, request)
}

func validSubjectWire(raw []byte) bool {
	var seen [3]bool
	for len(raw) != 0 {
		number, kind, size := protowire.ConsumeTag(raw)
		if size < 0 || kind != protowire.BytesType || number < 1 || number > 2 || seen[number] {
			return false
		}
		seen[number] = true
		raw = raw[size:]
		size = protowire.ConsumeFieldValue(number, kind, raw)
		if size < 0 {
			return false
		}
		raw = raw[size:]
	}
	return true
}

package currentintent

import (
	"context"
	"fmt"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/controller"
)

const MaxGRPCMessage = 4 * 1024
const MaxGRPCResponse = controller.MaxCommitIntentBytes + 16*1024

type grpcAdapter struct {
	v1.UnimplementedCurrentIntentServiceServer
	service *Service
}

func (a *grpcAdapter) GetCurrentIntent(ctx context.Context, request *v1.GetCurrentIntentRequest) (*v1.GetCurrentIntentResponse, error) {
	return a.service.get(ctx, request)
}

type strictCodec struct{}

func (strictCodec) Name() string { return "proto" }
func (strictCodec) Marshal(value any) ([]byte, error) {
	message, ok := value.(proto.Message)
	if !ok {
		return nil, fmt.Errorf("invalid response")
	}
	return proto.Marshal(message)
}
func (strictCodec) Unmarshal(data []byte, value any) error {
	request, ok := value.(*v1.GetCurrentIntentRequest)
	if !ok || !validWire(data) {
		return fmt.Errorf("invalid request")
	}
	return proto.Unmarshal(data, request)
}
func validWire(data []byte) bool {
	seen := [3]bool{}
	for len(data) != 0 {
		number, kind, n := protowire.ConsumeTag(data)
		if n < 0 || number < 1 || number > 2 || kind != protowire.BytesType || seen[number] {
			return false
		}
		seen[number] = true
		data = data[n:]
		n = protowire.ConsumeFieldValue(number, kind, data)
		if n < 0 {
			return false
		}
		data = data[n:]
	}
	return true
}

// NewGRPCServer registers only the bounded strict transport. Credentials and
// interceptors must be supplied by trusted assembly; production remains off.
func NewGRPCServer(service *Service, creds credentials.TransportCredentials, interceptors ...grpc.UnaryServerInterceptor) (*grpc.Server, error) {
	if service == nil || nilValue(service.auth) || nilValue(service.query) || nilValue(creds) {
		return nil, fmt.Errorf("configured current intent service and credentials are required")
	}
	for _, interceptor := range interceptors {
		if interceptor == nil {
			return nil, fmt.Errorf("nil interceptor")
		}
	}
	server := grpc.NewServer(grpc.MaxRecvMsgSize(MaxGRPCMessage), grpc.MaxSendMsgSize(MaxGRPCResponse), grpc.Creds(creds), grpc.ForceServerCodec(strictCodec{}), grpc.ChainUnaryInterceptor(interceptors...))
	v1.RegisterCurrentIntentServiceServer(server, &grpcAdapter{service: service})
	return server, nil
}

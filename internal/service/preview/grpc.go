package preview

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

const MaxGRPCMessage = controller.MaxCommitIntentBytes + 16*1024

type grpcAdapter struct {
	v1.UnimplementedPreviewServiceServer
	service *Service
}

func (a *grpcAdapter) PreviewIntent(ctx context.Context, request *v1.PreviewIntentRequest) (*v1.PreviewIntentResponse, error) {
	return a.service.preview(ctx, request)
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
	request, ok := value.(*v1.PreviewIntentRequest)
	if !ok || !validWire(data) {
		return fmt.Errorf("invalid request")
	}
	return proto.Unmarshal(data, request)
}
func validWire(data []byte) bool {
	seen := [6]bool{}
	for len(data) != 0 {
		number, kind, n := protowire.ConsumeTag(data)
		if n < 0 || number < 1 || number > 5 || seen[number] || (number == 3 && seen[5]) || (number == 5 && seen[3]) {
			return false
		}
		expected := protowire.BytesType
		if number == 3 || number == 5 {
			expected = protowire.VarintType
		}
		if kind != expected {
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

// NewGRPCServer exposes only the bounded strict binding. Trusted assembly must
// provide credentials and identity; this does not enable production access.
func NewGRPCServer(service *Service, creds credentials.TransportCredentials, interceptors ...grpc.UnaryServerInterceptor) (*grpc.Server, error) {
	if service == nil || nilValue(service.auth) || nilValue(service.query) || service.slots == nil || nilValue(creds) {
		return nil, fmt.Errorf("configured preview service and credentials are required")
	}
	for _, interceptor := range interceptors {
		if interceptor == nil {
			return nil, fmt.Errorf("nil interceptor")
		}
	}
	server := grpc.NewServer(grpc.MaxRecvMsgSize(MaxGRPCMessage), grpc.MaxSendMsgSize(MaxResponseBytes), grpc.Creds(creds), grpc.ForceServerCodec(strictCodec{}), grpc.ChainUnaryInterceptor(interceptors...))
	v1.RegisterPreviewServiceServer(server, &grpcAdapter{service: service})
	return server, nil
}

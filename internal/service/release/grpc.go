package release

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
	v1.UnimplementedReleaseServiceServer
	service *Service
}

// strictCodec checks the original wire before protobuf can collapse duplicate
// scalars or competing oneof branches. This server exposes only SubmitIntent.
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
	request, ok := value.(*v1.SubmitIntentRequest)
	if !ok || !validWire(data) {
		return fmt.Errorf("invalid request")
	}
	return proto.Unmarshal(data, request)
}

func validWire(data []byte) bool {
	seen := [9]bool{}
	for len(data) != 0 {
		number, kind, n := protowire.ConsumeTag(data)
		if n < 0 || number < 1 || number > 8 || seen[number] {
			return false
		}
		seen[number] = true
		if number == 5 || number == 6 {
			if kind != protowire.VarintType || (seen[5] && seen[6]) {
				return false
			}
		} else if kind != protowire.BytesType {
			return false
		}
		data = data[n:]
		n = protowire.ConsumeFieldValue(number, kind, data)
		if n < 0 {
			return false
		}
		data = data[n:]
	}
	return true
}

func (a *grpcAdapter) SubmitIntent(ctx context.Context, in *v1.SubmitIntentRequest) (*v1.SubmitIntentResponse, error) {
	return a.service.submit(ctx, in)
}

// NewGRPCServer applies the receive limit before protobuf decoding. Credentials
// and interceptors are supplied by trusted assembly; tests may use isolated
// in-memory credentials. This constructor does not implement production TLS,
// authentication, authorization or authority recovery.
func NewGRPCServer(service *Service, creds credentials.TransportCredentials, interceptors ...grpc.UnaryServerInterceptor) (*grpc.Server, error) {
	if service == nil || nilValue(service.auth) || service.commit == nil || nilValue(creds) {
		return nil, fmt.Errorf("configured release service and credentials are required")
	}
	for _, interceptor := range interceptors {
		if interceptor == nil {
			return nil, fmt.Errorf("nil interceptor")
		}
	}
	server := grpc.NewServer(grpc.MaxRecvMsgSize(MaxGRPCMessage), grpc.Creds(creds), grpc.ForceServerCodec(strictCodec{}), grpc.ChainUnaryInterceptor(interceptors...))
	v1.RegisterReleaseServiceServer(server, &grpcAdapter{service: service})
	return server, nil
}

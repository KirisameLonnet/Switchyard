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
	"switchyard/internal/service/binding"
	"switchyard/internal/service/egress"
	"switchyard/internal/service/objects"
)

const MaxGRPCMessage = controller.MaxCommitIntentBytes + 16*1024

type grpcAdapter struct {
	v1.UnimplementedReleaseServiceServer
	service *Service
}

// strictCodec checks the original wire before protobuf can collapse duplicate
// scalars or competing oneof branches. Optional role bindings use their own
// bounded recursive decoder on the shared mutation listener.
type strictCodec struct{ roleBindings, objectLibraries, egressTargets bool }

func (strictCodec) Name() string { return "proto" }
func (strictCodec) Marshal(value any) ([]byte, error) {
	message, ok := value.(proto.Message)
	if !ok {
		return nil, fmt.Errorf("invalid response")
	}
	return proto.Marshal(message)
}
func (codec strictCodec) Unmarshal(data []byte, value any) error {
	request, ok := value.(*v1.SubmitIntentRequest)
	if !ok {
		switch value.(type) {
		case *v1.GetEgressTargetRequest, *v1.PreviewEgressTargetRequest, *v1.SubmitEgressTargetRequest:
			if codec.egressTargets {
				return egress.DecodeGRPCRequest(data, value)
			}
			return fmt.Errorf("invalid request")
		case *v1.GetObjectLibraryRequest, *v1.GetObjectLibrarySourcesRequest, *v1.PreviewObjectLibraryRequest, *v1.SubmitObjectLibraryRequest:
			if codec.objectLibraries {
				return objects.DecodeGRPCRequest(data, value)
			}
			return fmt.Errorf("invalid request")
		}
		if codec.roleBindings {
			return binding.DecodeGRPCRequest(data, value)
		}
		return fmt.Errorf("invalid request")
	}
	if !validWire(data) {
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
	return newGRPCServer(service, nil, nil, nil, creds, interceptors...)
}

// NewGRPCServerWithRoleBindings shares the existing mutation listener and
// client CA while retaining the dedicated strict binding request decoder.
func NewGRPCServerWithRoleBindings(service *Service, bindings *binding.Service, creds credentials.TransportCredentials, interceptors ...grpc.UnaryServerInterceptor) (*grpc.Server, error) {
	if bindings == nil {
		return nil, fmt.Errorf("configured binding service is required")
	}
	return newGRPCServer(service, bindings, nil, nil, creds, interceptors...)
}

func NewGRPCServerWithRoleBindingsAndObjectLibraries(service *Service, bindings *binding.Service, libraries *objects.Service, creds credentials.TransportCredentials, interceptors ...grpc.UnaryServerInterceptor) (*grpc.Server, error) {
	if bindings == nil || libraries == nil {
		return nil, fmt.Errorf("configured binding and object library services are required")
	}
	return newGRPCServer(service, bindings, libraries, nil, creds, interceptors...)
}

func NewGRPCServerWithConfigurations(service *Service, bindings *binding.Service, libraries *objects.Service, targets *egress.Service, creds credentials.TransportCredentials, interceptors ...grpc.UnaryServerInterceptor) (*grpc.Server, error) {
	if bindings == nil || libraries == nil || targets == nil {
		return nil, fmt.Errorf("configured binding, library and egress services are required")
	}
	return newGRPCServer(service, bindings, libraries, targets, creds, interceptors...)
}

func newGRPCServer(service *Service, bindings *binding.Service, libraries *objects.Service, targets *egress.Service, creds credentials.TransportCredentials, interceptors ...grpc.UnaryServerInterceptor) (*grpc.Server, error) {
	if service == nil || nilValue(service.auth) || service.commit == nil || nilValue(creds) {
		return nil, fmt.Errorf("configured release service and credentials are required")
	}
	for _, interceptor := range interceptors {
		if interceptor == nil {
			return nil, fmt.Errorf("nil interceptor")
		}
	}
	server := grpc.NewServer(grpc.MaxRecvMsgSize(MaxGRPCMessage), grpc.MaxSendMsgSize(binding.MaxResponseBytes), grpc.Creds(creds), grpc.ForceServerCodec(strictCodec{roleBindings: bindings != nil, objectLibraries: libraries != nil, egressTargets: targets != nil}), grpc.ChainUnaryInterceptor(interceptors...))
	v1.RegisterReleaseServiceServer(server, &grpcAdapter{service: service})
	if bindings != nil {
		if err := binding.RegisterGRPC(server, bindings); err != nil {
			return nil, err
		}
	}
	if libraries != nil {
		if err := objects.RegisterGRPC(server, libraries); err != nil {
			return nil, err
		}
	}
	if targets != nil {
		if err := egress.RegisterGRPC(server, targets); err != nil {
			return nil, err
		}
	}
	return server, nil
}

package audit

import (
	"errors"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/proto"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/controller"
	"switchyard/internal/service/strictmessage"
)

var requestLimits = strictmessage.Limits{MaxBytes: 4096, MaxDepth: 1, MaxList: 1}

type strictCodec struct{}

func (strictCodec) Name() string { return "proto" }

func (strictCodec) Marshal(value any) ([]byte, error) {
	message, ok := value.(proto.Message)
	if !ok {
		return nil, errors.New("invalid audit response")
	}
	return proto.Marshal(message)
}

func (strictCodec) Unmarshal(raw []byte, value any) error {
	switch value.(type) {
	case *v1.ListAuditEventsRequest, *v1.GetAuditEventRequest:
		message := value.(proto.Message)
		if message.ProtoReflect().IsValid() && strictmessage.ValidWire(raw, message.ProtoReflect().Descriptor(), requestLimits) {
			return proto.Unmarshal(raw, message)
		}
	}
	return errors.New("invalid audit request")
}

func NewGRPCServer(service *Service, creds credentials.TransportCredentials, interceptors ...grpc.UnaryServerInterceptor) (*grpc.Server, error) {
	if service == nil || creds == nil {
		return nil, controller.ErrServiceNotConfigured
	}
	server := grpc.NewServer(grpc.Creds(creds), grpc.MaxRecvMsgSize(requestLimits.MaxBytes), grpc.ForceServerCodec(strictCodec{}), grpc.ChainUnaryInterceptor(interceptors...))
	v1.RegisterAuditServiceServer(server, service)
	return server, nil
}

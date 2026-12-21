package inventory

import (
	"context"
	"fmt"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

type grpcAdapter struct {
	v1.UnimplementedInventoryServiceServer
	service *Service
}

func (a *grpcAdapter) GetIngressSubject(ctx context.Context, req *v1.GetIngressSubjectRequest) (*v1.GetIngressSubjectResponse, error) {
	return a.service.getIngressSubject(ctx, req)
}

func (a *grpcAdapter) GetInventoryObservation(ctx context.Context, req *v1.GetInventoryObservationRequest) (*v1.GetInventoryObservationResponse, error) {
	return a.service.getInventoryObservation(ctx, req)
}

func (a *grpcAdapter) ListInventory(ctx context.Context, req *v1.ListInventoryRequest) (*v1.ListInventoryResponse, error) {
	return a.service.listInventory(ctx, req)
}

func (a *grpcAdapter) ConfirmInterfaceIdentity(ctx context.Context, req *v1.ConfirmInterfaceIdentityRequest) (*v1.ConfirmInterfaceIdentityResponse, error) {
	return a.service.confirmInterface(ctx, req)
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
func NewGRPCServer(service *Service, creds credentials.TransportCredentials, observers ...*ObservationService) (*grpc.Server, error) {
	return NewObservedGRPCServer(service, creds, nil, observers...)
}

func NewObservedGRPCServer(service *Service, creds credentials.TransportCredentials, interceptor grpc.UnaryServerInterceptor, observers ...*ObservationService) (*grpc.Server, error) {
	if !service.configured() || isNil(creds) || len(observers) > 1 || len(observers) == 1 && observers[0] == nil {
		return nil, fmt.Errorf("configured inventory service and credentials are required")
	}
	options := []grpc.ServerOption{grpc.Creds(creds), grpc.MaxRecvMsgSize(max(InventoryEnvelopeLimit+4096, domain.PolicyPreparationPayloadLimit+8)), grpc.MaxSendMsgSize(4 << 20), grpc.ForceServerCodec(subjectCodec{})}
	if interceptor != nil {
		options = append(options, grpc.UnaryInterceptor(interceptor))
	}
	server := grpc.NewServer(options...)
	if err := RegisterGRPC(server, service); err != nil {
		return nil, err
	}
	if len(observers) == 1 {
		v1.RegisterNodeInventoryServiceServer(server, observers[0])
	}
	return server, nil
}

type subjectCodec struct{}

func (subjectCodec) Name() string { return "proto" }

func (subjectCodec) Marshal(value any) ([]byte, error) {
	switch response := value.(type) {
	case *v1.NodeCredential:
		return proto.Marshal(response)
	case *v1.ConfirmInterfaceIdentityResponse:
		return proto.Marshal(response)
	case *v1.ListInventoryResponse:
		return proto.Marshal(response)
	case *v1.GetIngressSubjectResponse:
		return proto.Marshal(response)
	case *v1.GetInventoryObservationResponse:
		return proto.Marshal(response)
	case *v1.RecordInventoryObservationResponse:
		return proto.Marshal(response)
	case *v1.GetInventoryCursorResponse:
		return proto.Marshal(response)
	case *v1.PollNativePolicyImportResponse:
		return proto.Marshal(response)
	case *v1.ReportNativePolicyImportResponse:
		return proto.Marshal(response)
	case *v1.PollPolicyPreparationResponse, *v1.ReportPolicyPreparationResponse, *v1.PollDevicePolicyTargetResponse, *v1.ReportDevicePolicyTargetResponse:
		return proto.Marshal(value.(proto.Message))
	case *v1.PollEnrolledDevicePolicyInstallResponse, *v1.RecordOPNsenseReceiptResponse, *v1.RecordOPNsenseReadinessResponse,
		*v1.RecordOPNsenseConflictResponse, *v1.RecordOpenWrtRoutedReceiptResponse, *v1.RecordOpenWrtPolicyReadinessResponse:
		return proto.Marshal(value.(proto.Message))
	case *v1.WaitRouteStagePermitResponse, *v1.CurrentRouteStageResponse, *v1.ClaimRouteStageResponse, *v1.RecordRouteStageReceiptResponse,
		*v1.ClaimRouteStageObservationResponse, *v1.RecordRouteStageObservationResponse, *v1.RecordRouteStageConflictResponse,
		*v1.ClaimRouteStageGuardObservationResponse, *v1.RecordRouteStageGuardObservationResponse,
		*v1.PrepareRouteStageGuardChangeResponse, *v1.ClaimRouteStageGuardChangeResponse, *v1.PrepareRouteStageReceiptRecoveryResponse,
		*v1.ClaimPFScopeRetirementPeerResponse, *v1.RecordPFScopeRetirementPeerResponse:
		return proto.Marshal(value.(proto.Message))
	default:
		return nil, fmt.Errorf("invalid inventory response")
	}
}

func (subjectCodec) Unmarshal(raw []byte, value any) error {
	switch request := value.(type) {
	case *v1.RotateNodeCredentialRequest:
		if len(raw) > 8<<10 || !validInventoryWire(raw, map[protowire.Number]protowire.Type{1: 2}) {
			return fmt.Errorf("invalid inventory request")
		}
		return proto.Unmarshal(raw, request)
	case *v1.ConfirmInterfaceIdentityRequest:
		if len(raw) > 8<<10 || !validInventoryWire(raw, map[protowire.Number]protowire.Type{1: 2, 2: 2, 3: 2, 4: 2, 5: 0, 6: 2, 7: 2, 8: 2, 9: 0, 10: 2}) {
			return fmt.Errorf("invalid inventory request")
		}
		return proto.Unmarshal(raw, request)
	case *v1.ListInventoryRequest:
		if len(raw) > 8<<10 || !validInventoryWire(raw, map[protowire.Number]protowire.Type{1: 2, 2: 0, 3: 2, 4: 2, 5: 2, 6: 2, 7: 0, 8: 2}) {
			return fmt.Errorf("invalid inventory request")
		}
		return proto.Unmarshal(raw, request)
	case *v1.GetIngressSubjectRequest:
		if len(raw) > 4<<10 || !validSubjectWire(raw) {
			return fmt.Errorf("invalid inventory request")
		}
		return proto.Unmarshal(raw, request)
	case *v1.GetInventoryObservationRequest:
		if len(raw) > 8<<10 || !validInventoryWire(raw, map[protowire.Number]protowire.Type{1: 2, 2: 2, 3: 2, 4: 2, 5: 0, 6: 2, 7: 0, 8: 2}) {
			return fmt.Errorf("invalid inventory request")
		}
		return proto.Unmarshal(raw, request)
	case *v1.RecordInventoryObservationRequest:
		if len(raw) > InventoryEnvelopeLimit+4096 || !validInventoryWire(raw, map[protowire.Number]protowire.Type{1: 2}) {
			return fmt.Errorf("invalid inventory request")
		}
		return proto.Unmarshal(raw, request)
	case *v1.GetInventoryCursorRequest:
		if len(raw) > 4<<10 || !validInventoryWire(raw, map[protowire.Number]protowire.Type{1: 2, 2: 0, 3: 2}) {
			return fmt.Errorf("invalid inventory request")
		}
		return proto.Unmarshal(raw, request)
	case *v1.PollNativePolicyImportRequest:
		if len(raw) > 512 || !validInventoryWire(raw, map[protowire.Number]protowire.Type{1: 2}) {
			return fmt.Errorf("invalid native import request")
		}
		return proto.Unmarshal(raw, request)
	case *v1.ReportNativePolicyImportRequest:
		if len(raw) > InventoryEnvelopeLimit || !validInventoryWire(raw, map[protowire.Number]protowire.Type{1: 2}) {
			return fmt.Errorf("invalid native import result")
		}
		return proto.Unmarshal(raw, request)
	case *v1.PollPolicyPreparationRequest, *v1.PollDevicePolicyTargetRequest:
		if len(raw) > 512 || !validInventoryWire(raw, map[protowire.Number]protowire.Type{1: 2}) {
			return fmt.Errorf("invalid policy preparation request")
		}
		return proto.Unmarshal(raw, value.(proto.Message))
	case *v1.PollEnrolledDevicePolicyInstallRequest:
		if len(raw) > 1024 || !validInventoryWire(raw, map[protowire.Number]protowire.Type{1: 2, 2: 2}) {
			return fmt.Errorf("invalid enrolled installation request")
		}
		return proto.Unmarshal(raw, request)
	case *v1.RecordOPNsenseReceiptRequest, *v1.RecordOPNsenseReadinessRequest, *v1.RecordOPNsenseConflictRequest,
		*v1.RecordOpenWrtRoutedReceiptRequest, *v1.RecordOpenWrtPolicyReadinessRequest:
		if len(raw) > (16<<10)+8 || !validInventoryWire(raw, map[protowire.Number]protowire.Type{1: 2}) {
			return fmt.Errorf("invalid enrolled installation report")
		}
		return proto.Unmarshal(raw, value.(proto.Message))
	case *v1.ReportPolicyPreparationRequest:
		if len(raw) > domain.PolicyPreparationPayloadLimit+8 || !validInventoryWire(raw, map[protowire.Number]protowire.Type{1: 2}) {
			return fmt.Errorf("invalid policy preparation result")
		}
		return proto.Unmarshal(raw, request)
	case *v1.ReportDevicePolicyTargetRequest:
		if len(raw) > domain.DevicePolicyTargetProofLimit+8 || !validInventoryWire(raw, map[protowire.Number]protowire.Type{1: 2}) {
			return fmt.Errorf("invalid policy target verification result")
		}
		return proto.Unmarshal(raw, request)
	case *v1.WaitRouteStagePermitRequest:
		if len(raw) > 1024 || !validInventoryWire(raw, map[protowire.Number]protowire.Type{1: 2, 2: 2, 3: 2, 4: 2, 5: 2}) {
			return fmt.Errorf("invalid route stage wait")
		}
		return proto.Unmarshal(raw, request)
	case *v1.CurrentRouteStageRequest:
		return decodeEnrolledStageWire(raw, request, 64, false)
	case *v1.ClaimRouteStageRequest, *v1.RecordRouteStageReceiptRequest, *v1.ClaimRouteStageObservationRequest,
		*v1.ClaimRouteStageGuardObservationRequest, *v1.PrepareRouteStageReceiptRecoveryRequest:
		return decodeEnrolledStageWire(raw, value.(proto.Message), (128<<10)+8, false)
	case *v1.RecordRouteStageObservationRequest, *v1.RecordRouteStageGuardObservationRequest, *v1.RecordRouteStageConflictRequest:
		return decodeEnrolledStageWire(raw, value.(proto.Message), (8<<10)+8, false)
	case *v1.ClaimPFScopeRetirementPeerRequest, *v1.RecordPFScopeRetirementPeerRequest:
		return decodeEnrolledStageWire(raw, value.(proto.Message), (16<<10)+8, false)
	case *v1.PrepareRouteStageGuardChangeRequest, *v1.ClaimRouteStageGuardChangeRequest:
		return decodeEnrolledStageWire(raw, value.(proto.Message), (136<<10)+16, true)
	default:
		return fmt.Errorf("invalid inventory request")
	}
}

func decodeEnrolledStageWire(raw []byte, req proto.Message, limit int, secondField bool) error {
	fields := map[protowire.Number]protowire.Type{1: protowire.BytesType}
	if secondField {
		fields[2] = protowire.BytesType
	}
	if len(raw) > limit || !validInventoryWire(raw, fields) {
		return fmt.Errorf("invalid route stage request")
	}
	return proto.Unmarshal(raw, req)
}

func validInventoryWire(raw []byte, fields map[protowire.Number]protowire.Type) bool {
	seen := make(map[protowire.Number]bool, len(fields))
	for len(raw) != 0 {
		number, kind, size := protowire.ConsumeTag(raw)
		want, known := fields[number]
		if size < 0 || !known || kind != want || seen[number] {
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

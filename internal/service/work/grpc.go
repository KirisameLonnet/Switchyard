package work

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

const MaxGRPCMessage = 4 * 1024

type grpcAdapter struct {
	v1.UnimplementedWorkServiceServer
	service *Service
}

func (a *grpcAdapter) GetCommitWork(ctx context.Context, request *v1.GetCommitWorkRequest) (*v1.GetCommitWorkResponse, error) {
	return a.service.get(ctx, request)
}

func (a *grpcAdapter) GetCommitWorkArtifact(ctx context.Context, request *v1.GetCommitWorkRequest) (*v1.GetCommitWorkArtifactResponse, error) {
	return a.service.getArtifact(ctx, request)
}

func (a *grpcAdapter) ListCommitWork(ctx context.Context, request *v1.ListCommitWorkRequest) (*v1.ListCommitWorkResponse, error) {
	return a.service.list(ctx, request)
}

func (a *grpcAdapter) InspectWorkTraffic(ctx context.Context, request *v1.InspectWorkTrafficRequest) (*v1.InspectWorkTrafficResponse, error) {
	return a.service.inspectTraffic(ctx, request)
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
	switch request := value.(type) {
	case *v1.PollDevicePolicyTargetRequest:
		if len(data) <= MaxGRPCMessage && validBytesWire(data, 1) {
			return proto.Unmarshal(data, request)
		}
	case *v1.ReportDevicePolicyTargetRequest:
		if len(data) <= domain.DevicePolicyTargetProofLimit+8 && validBytesWire(data, 1) {
			return proto.Unmarshal(data, request)
		}
	case *v1.PollPolicyPreparationRequest:
		if len(data) <= MaxGRPCMessage && validBytesWire(data, 1) {
			return proto.Unmarshal(data, request)
		}
	case *v1.ReportPolicyPreparationRequest:
		if len(data) <= domain.PolicyPreparationPayloadLimit+8 && validBytesWire(data, 1) {
			return proto.Unmarshal(data, request)
		}
	case *v1.GetCommitWorkRequest:
		if len(data) <= MaxGRPCMessage && validWire(data) {
			return proto.Unmarshal(data, request)
		}
	case *v1.ListCommitWorkRequest:
		if len(data) <= MaxGRPCMessage && validWorkListWire(data) {
			return proto.Unmarshal(data, request)
		}
	case *v1.InspectWorkTrafficRequest:
		if len(data) <= MaxGRPCMessage && validBytesWire(data, 13) {
			return proto.Unmarshal(data, request)
		}
	case *v1.RecordRoutedReceiptRequest, *v1.RecordRoutedConflictRequest, *v1.RecordOPNsenseReceiptRequest,
		*v1.RecordOPNsenseReadinessRequest, *v1.RecordOpenWrtBlockReceiptRequest, *v1.RecordOpenWrtRoutedReceiptRequest,
		*v1.RecordOpenWrtPolicyReadinessRequest, *v1.RecordOPNsenseConflictRequest, *v1.RecordRoleBindingReceiptRequest,
		*v1.ClaimPFScopeRetirementPeerRequest, *v1.RecordPFScopeRetirementPeerRequest,
		*v1.RecordEgressSwitchRequest, *v1.RecordEgressSwitchAlertRequest, *v1.RecordEgressSwitchConflictRequest:
		if len(data) <= routedReceiptMessageLimit+8 && validBytesWire(data, 1) {
			return proto.Unmarshal(data, value.(proto.Message))
		}
	case *v1.ClaimEgressSwitchDirectiveRequest:
		if len(data) <= routedReceiptMessageLimit+8 && validBytesWire(data, 1) {
			return proto.Unmarshal(data, value.(proto.Message))
		}
	case *v1.ReportEgressSwitchDirectiveRequest:
		if len(data) <= 2*routedReceiptMessageLimit+16 && validBytesWire(data, 2) {
			return proto.Unmarshal(data, value.(proto.Message))
		}
	case *v1.ClaimRoleBindingObservationRequest, *v1.RecordRoleBindingObservationRequest:
		if len(data) <= routedReceiptMessageLimit+8 && validBindingObservationWire(data) {
			return proto.Unmarshal(data, value.(proto.Message))
		}
	case *v1.ClaimRouteStageRequest, *v1.RecordRouteStageReceiptRequest, *v1.ClaimRouteStageObservationRequest,
		*v1.ClaimRouteStageGuardObservationRequest, *v1.PrepareRouteStageReceiptRecoveryRequest:
		if len(data) <= routeStageMessageLimit+8 && validBytesWire(data, 1) {
			return proto.Unmarshal(data, value.(proto.Message))
		}
	case *v1.RecordRouteStageObservationRequest, *v1.RecordRouteStageGuardObservationRequest, *v1.RecordRouteStageConflictRequest:
		if len(data) <= routeStageSampleLimit+8 && validBytesWire(data, 1) {
			return proto.Unmarshal(data, value.(proto.Message))
		}
	case *v1.PrepareRouteStageGuardChangeRequest, *v1.ClaimRouteStageGuardChangeRequest:
		if len(data) <= routeStageMessageLimit+routeStageSampleLimit+16 && validBytesWire(data, 2) {
			return proto.Unmarshal(data, value.(proto.Message))
		}
	case *v1.WaitRouteStagePermitRequest:
		if len(data) <= 1024 && validBytesWire(data, 5) {
			return proto.Unmarshal(data, request)
		}
	case *v1.CurrentRouteStageRequest:
		if len(data) <= 64 && validBytesWire(data, 1) {
			return proto.Unmarshal(data, request)
		}
	case *v1.CurrentRoleBindingRequest:
		if len(data) <= 256 && validBytesWire(data, 1) {
			return proto.Unmarshal(data, request)
		}
	}
	return fmt.Errorf("invalid request")
}
func validWire(data []byte) bool { return validBytesWire(data, 3) }

func validBindingObservationWire(data []byte) bool {
	seen := [3]bool{}
	for len(data) != 0 {
		number, kind, n := protowire.ConsumeTag(data)
		if n < 0 || number < 1 || number > 2 || seen[number] {
			return false
		}
		seen[number] = true
		data = data[n:]
		switch {
		case number == 1 && kind == protowire.BytesType:
			_, n = protowire.ConsumeBytes(data)
		case number == 2 && kind == protowire.VarintType:
			var flag uint64
			flag, n = protowire.ConsumeVarint(data)
			if flag > 1 {
				return false
			}
		default:
			return false
		}
		if n < 0 {
			return false
		}
		data = data[n:]
	}
	return true
}

func validWorkListWire(data []byte) bool {
	seen := [5]bool{}
	for len(data) != 0 {
		number, kind, n := protowire.ConsumeTag(data)
		if n < 0 || number < 1 || number > 4 || seen[number] {
			return false
		}
		seen[number] = true
		data = data[n:]
		if number <= 2 && kind == protowire.BytesType {
			_, n = protowire.ConsumeBytes(data)
		} else if number >= 3 && kind == protowire.VarintType {
			var value uint64
			value, n = protowire.ConsumeVarint(data)
			if number == 4 && value > uint64(^uint32(0)) {
				return false
			}
		} else {
			return false
		}
		if n < 0 {
			return false
		}
		data = data[n:]
	}
	return true
}

func validBytesWire(data []byte, fields protowire.Number) bool {
	var seen uint64
	for len(data) != 0 {
		number, kind, n := protowire.ConsumeTag(data)
		if n < 0 || number < 1 || number > fields || number >= 64 || kind != protowire.BytesType || seen&(uint64(1)<<number) != 0 {
			return false
		}
		seen |= uint64(1) << number
		data = data[n:]
		n = protowire.ConsumeFieldValue(number, kind, data)
		if n < 0 {
			return false
		}
		data = data[n:]
	}
	return true
}

// NewGRPCServer provides an isolated registration with bounded strict wire
// decoding. The trusted caller must configure credentials and interceptors;
// this function does not supply production authentication or authorization.
func NewGRPCServer(service *Service, creds credentials.TransportCredentials, interceptors ...grpc.UnaryServerInterceptor) (*grpc.Server, error) {
	return newGRPCServer(service, nil, creds, interceptors...)
}

func NewGRPCServerWithReceipts(service *Service, receipts *RoutedReceiptService, creds credentials.TransportCredentials, interceptors ...grpc.UnaryServerInterceptor) (*grpc.Server, error) {
	if receipts == nil {
		return nil, fmt.Errorf("configured routed receipt service is required")
	}
	return newGRPCServer(service, receipts, creds, interceptors...)
}

func newGRPCServer(service *Service, receipts *RoutedReceiptService, creds credentials.TransportCredentials, interceptors ...grpc.UnaryServerInterceptor) (*grpc.Server, error) {
	if service == nil || nilValue(service.auth) || nilValue(service.query) || nilValue(creds) {
		return nil, fmt.Errorf("configured work service and credentials are required")
	}
	for _, interceptor := range interceptors {
		if interceptor == nil {
			return nil, fmt.Errorf("nil interceptor")
		}
	}
	limit := MaxGRPCMessage
	if receipts != nil {
		limit = routedReceiptMessageLimit + 8
		if _, ok := receipts.writer.(routeStageAuthority); ok {
			limit = routeStageMessageLimit + routeStageSampleLimit + 16
		}
		if _, ok := receipts.writer.(policyPreparationAuthority); ok {
			limit = max(limit, domain.PolicyPreparationPayloadLimit+8)
		}
	}
	server := grpc.NewServer(grpc.MaxRecvMsgSize(limit), grpc.Creds(creds), grpc.ForceServerCodec(strictCodec{}), grpc.ChainUnaryInterceptor(interceptors...))
	v1.RegisterWorkServiceServer(server, &grpcAdapter{service: service})
	if receipts != nil {
		v1.RegisterRoutedReceiptServiceServer(server, receipts)
	}
	return server, nil
}

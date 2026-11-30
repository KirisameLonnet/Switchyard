package inventory

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

const InventoryEnvelopeLimit = domain.MaxInventorySnapshotBytes + 8192

type NodeObservationPrincipal struct {
	CertificateSHA256 string
	Scope             domain.NodeRecoveryScope
}

type ObservationWriter interface {
	RecordInventoryObservation(context.Context, domain.NodeRecoveryScope, domain.SignedInventoryObservation) error
	LookupNodeInventoryCursor(context.Context, domain.InventoryObservationScope, domain.InventorySource) (domain.InventoryObservationCursor, error)
}

func (s *ObservationService) GetInventoryCursor(ctx context.Context, req *v1.GetInventoryCursorRequest) (*v1.GetInventoryCursorResponse, error) {
	if s == nil || isNil(s.auth) || isNil(s.writer) || ctx == nil {
		return nil, status.Error(codes.Unavailable, "inventory observation service is unavailable")
	}
	principal, err := s.auth.Authenticate(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, "node certificate required")
	}
	from, allowed := s.principals[principal.ID]
	if !allowed {
		return nil, status.Error(codes.PermissionDenied, "node inventory scope is not authorized")
	}
	if req == nil || len(req.ProtoReflect().GetUnknown()) != 0 {
		return nil, status.Error(codes.InvalidArgument, "invalid inventory cursor scope")
	}
	scope, source := inventoryRequestScope(&v1.GetInventoryObservationRequest{TenantId: from.TenantID, NodeId: from.NodeID, NamespaceId: from.NamespaceID,
		IngressPointId: req.GetIngressPointId(), SourceKind: req.GetSourceKind(), SourceKey: req.GetSourceKey()})
	if !scope.Valid() || !source.Valid() {
		return nil, status.Error(codes.InvalidArgument, "invalid inventory cursor scope")
	}
	cursor, err := s.writer.LookupNodeInventoryCursor(ctx, scope, source)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "inventory cursor is unavailable")
	}
	response := &v1.GetInventoryCursorResponse{NodeBootId: cursor.NodeBootID, PreviousNodeBootId: cursor.PreviousNodeBootID}
	if cursor.LastObservation != nil {
		if cursor.LastObservation.Observation.Scope != scope || cursor.LastObservation.Observation.Source != source {
			return nil, status.Error(codes.Unavailable, "inventory cursor is unavailable")
		}
		raw, err := json.Marshal(cursor.LastObservation)
		if err != nil || len(raw) > InventoryEnvelopeLimit {
			return nil, status.Error(codes.Unavailable, "inventory cursor is unavailable")
		}
		response.SignedObservation = raw
	}
	return response, nil
}

type ObservationService struct {
	v1.UnimplementedNodeInventoryServiceServer
	auth       Authenticator
	writer     ObservationWriter
	principals map[string]domain.NodeRecoveryScope
}

func NewObservationService(auth Authenticator, writer ObservationWriter, nodes []NodeObservationPrincipal) (*ObservationService, error) {
	if isNil(auth) || isNil(writer) || len(nodes) == 0 || len(nodes) > 1024 {
		return nil, errors.New("inventory node authentication, writer and scopes are required")
	}
	principals := make(map[string]domain.NodeRecoveryScope, len(nodes))
	for _, node := range nodes {
		key, err := hex.DecodeString(node.CertificateSHA256)
		id := "mtls:v1:" + node.CertificateSHA256
		scope := domain.InventoryObservationScope{NodeRecoveryScope: node.Scope, IngressPointID: "validation"}
		if err != nil || len(key) != 32 || hex.EncodeToString(key) != node.CertificateSHA256 || !scope.Valid() {
			return nil, errors.New("invalid inventory node principal")
		}
		if _, duplicate := principals[id]; duplicate {
			return nil, errors.New("duplicate inventory node principal")
		}
		principals[id] = node.Scope
	}
	return &ObservationService{auth: auth, writer: writer, principals: principals}, nil
}

func (s *ObservationService) RecordInventoryObservation(ctx context.Context, req *v1.RecordInventoryObservationRequest) (*v1.RecordInventoryObservationResponse, error) {
	if s == nil || isNil(s.auth) || isNil(s.writer) || ctx == nil {
		return nil, status.Error(codes.Unavailable, "inventory observation service is unavailable")
	}
	principal, err := s.auth.Authenticate(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, "node certificate required")
	}
	scope, allowed := s.principals[principal.ID]
	if !allowed {
		return nil, status.Error(codes.PermissionDenied, "node inventory scope is not authorized")
	}
	if req == nil || len(req.ProtoReflect().GetUnknown()) != 0 || len(req.GetSignedObservation()) == 0 || len(req.GetSignedObservation()) > InventoryEnvelopeLimit {
		return nil, status.Error(codes.InvalidArgument, "invalid signed inventory observation")
	}
	raw := req.GetSignedObservation()
	var proof domain.SignedInventoryObservation
	if json.Unmarshal(raw, &proof) != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid signed inventory observation")
	}
	canonical, err := json.Marshal(proof)
	if err != nil || !bytes.Equal(canonical, raw) {
		return nil, status.Error(codes.InvalidArgument, "invalid signed inventory observation")
	}
	if scope != proof.Observation.Scope.NodeRecoveryScope {
		return nil, status.Error(codes.PermissionDenied, "node inventory scope is not authorized")
	}
	if err := s.writer.RecordInventoryObservation(ctx, scope, proof); err != nil {
		if errors.Is(err, domain.ErrInventoryObservation) || errors.Is(err, domain.ErrInventorySequence) {
			return nil, status.Error(codes.FailedPrecondition, "inventory observation verification failed")
		}
		return nil, status.Error(codes.Unavailable, "inventory observation could not be recorded")
	}
	return &v1.RecordInventoryObservationResponse{SnapshotHash: proof.Observation.SnapshotHash, Sequence: proof.Observation.Sequence}, nil
}

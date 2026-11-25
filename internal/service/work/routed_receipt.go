package work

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
	"switchyard/internal/service/inventory"
)

const routedReceiptMessageLimit = 16 << 10

type RoutedReceiptPrincipal struct {
	CertificateSHA256 string                   `json:"certificateSha256"`
	Scope             domain.NodeRecoveryScope `json:"scope"`
}

type RoutedReceiptWriter interface {
	RecordRoutedInstallation(context.Context, domain.SignedRoutedInstallation) error
}

type RoutedReceiptService struct {
	v1.UnimplementedRoutedReceiptServiceServer
	auth       inventory.Authenticator
	writer     RoutedReceiptWriter
	principals map[string]domain.NodeRecoveryScope
}

func NewRoutedReceiptService(auth inventory.Authenticator, writer RoutedReceiptWriter, principals []RoutedReceiptPrincipal) (*RoutedReceiptService, error) {
	if nilValue(auth) || nilValue(writer) || len(principals) == 0 || len(principals) > 1024 {
		return nil, errors.New("routed receipt authentication, writer and node scopes are required")
	}
	byCertificate := make(map[string]domain.NodeRecoveryScope, len(principals))
	for _, node := range principals {
		digest, err := hex.DecodeString(node.CertificateSHA256)
		id := "mtls:v1:" + node.CertificateSHA256
		scope := node.Scope
		if err != nil || len(digest) != 32 || hex.EncodeToString(digest) != node.CertificateSHA256 ||
			!validID(scope.TenantID) || !validID(scope.NodeID) || !validID(scope.NamespaceID) {
			return nil, errors.New("invalid routed receipt node principal")
		}
		if _, duplicate := byCertificate[id]; duplicate {
			return nil, errors.New("duplicate routed receipt node principal")
		}
		byCertificate[id] = scope
	}
	return &RoutedReceiptService{auth: auth, writer: writer, principals: byCertificate}, nil
}

func (s *RoutedReceiptService) RecordRoutedReceipt(ctx context.Context, request *v1.RecordRoutedReceiptRequest) (*v1.RecordRoutedReceiptResponse, error) {
	principal, err := s.auth.Authenticate(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, "node certificate required")
	}
	scope, permitted := s.principals[principal.ID]
	if !permitted {
		return nil, status.Error(codes.PermissionDenied, "node receipt scope is not authorized")
	}
	var receipt domain.SignedRoutedInstallation
	raw := request.GetSignedReceipt()
	if len(raw) == 0 || len(raw) > routedReceiptMessageLimit || json.Unmarshal(raw, &receipt) != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid signed routed receipt")
	}
	canonical, err := json.Marshal(receipt)
	if err != nil || !bytes.Equal(canonical, raw) {
		return nil, status.Error(codes.InvalidArgument, "invalid signed routed receipt")
	}
	if receipt.Installation.Permit.RecoveryScope() != scope {
		return nil, status.Error(codes.PermissionDenied, "node receipt scope is not authorized")
	}
	if err := s.writer.RecordRoutedInstallation(ctx, receipt); err != nil {
		if errors.Is(err, domain.ErrRoutedReceipt) {
			return nil, status.Error(codes.FailedPrecondition, "node receipt verification failed")
		}
		return nil, status.Error(codes.Unavailable, "node receipt authority is unavailable")
	}
	return &v1.RecordRoutedReceiptResponse{}, nil
}

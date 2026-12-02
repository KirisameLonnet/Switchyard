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
	RecordRoutedConflict(context.Context, domain.SignedRoutedConflict) error
	RecordOPNsenseInstallation(context.Context, domain.SignedOPNsenseInstallation) error
	RecordOPNsenseReadiness(context.Context, domain.SignedOPNsenseReadiness) error
	RecordOpenWrtBlockInstallation(context.Context, domain.SignedOpenWrtBlockInstallation) error
	RecordOpenWrtRoutedInstallation(context.Context, domain.SignedOpenWrtRoutedInstallation) error
	RecordOPNsenseConflict(context.Context, domain.SignedOPNsenseConflict) error
}

type RoutedReceiptService struct {
	v1.UnimplementedRoutedReceiptServiceServer
	auth          inventory.Authenticator
	writer        RoutedReceiptWriter
	principals    map[string]domain.NodeRecoveryScope
	enrolledStage func(context.Context) (domain.NodeRecoveryScope, RoutedReceiptWriter, error)
	staticStage   func(context.Context, domain.NodeRecoveryScope) (RoutedReceiptWriter, error)
}

// WithStagedDependencies lets configured nodes verify dynamically enrolled
// dependencies. Configure it once, before registering the receipt service.
func (s *RoutedReceiptService) WithStagedDependencies(resolve func(context.Context, domain.NodeRecoveryScope) (RoutedReceiptWriter, error)) {
	s.staticStage = resolve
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
	scope, err := s.nodeScope(ctx)
	if err != nil {
		return nil, err
	}
	var receipt domain.SignedRoutedInstallation
	if !decodeRoutedObservation(request.GetSignedReceipt(), &receipt) {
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

func (s *RoutedReceiptService) RecordRoutedConflict(ctx context.Context, request *v1.RecordRoutedConflictRequest) (*v1.RecordRoutedConflictResponse, error) {
	scope, err := s.nodeScope(ctx)
	if err != nil {
		return nil, err
	}
	var conflict domain.SignedRoutedConflict
	if !decodeRoutedObservation(request.GetSignedConflict(), &conflict) {
		return nil, status.Error(codes.InvalidArgument, "invalid signed routed conflict")
	}
	if conflict.Observation.Permit.RecoveryScope() != scope {
		return nil, status.Error(codes.PermissionDenied, "node receipt scope is not authorized")
	}
	if err := s.writer.RecordRoutedConflict(ctx, conflict); err != nil {
		if errors.Is(err, domain.ErrRoutedConflictProof) {
			return nil, status.Error(codes.FailedPrecondition, "node conflict verification failed")
		}
		return nil, status.Error(codes.Unavailable, "node conflict authority is unavailable")
	}
	return &v1.RecordRoutedConflictResponse{}, nil
}

func (s *RoutedReceiptService) RecordOPNsenseReceipt(ctx context.Context, request *v1.RecordOPNsenseReceiptRequest) (*v1.RecordOPNsenseReceiptResponse, error) {
	scope, err := s.nodeScope(ctx)
	if err != nil {
		return nil, err
	}
	var receipt domain.SignedOPNsenseInstallation
	if !decodeRoutedObservation(request.GetSignedReceipt(), &receipt) {
		return nil, status.Error(codes.InvalidArgument, "invalid signed OPNsense receipt")
	}
	if receipt.Installation.Permit.NodeRecoveryScope != scope {
		return nil, status.Error(codes.PermissionDenied, "node receipt scope is not authorized")
	}
	if err := s.writer.RecordOPNsenseInstallation(ctx, receipt); err != nil {
		if errors.Is(err, domain.ErrOPNsenseReceipt) {
			return nil, status.Error(codes.FailedPrecondition, "OPNsense receipt verification failed")
		}
		return nil, status.Error(codes.Unavailable, "OPNsense receipt authority is unavailable")
	}
	return &v1.RecordOPNsenseReceiptResponse{}, nil
}

func (s *RoutedReceiptService) RecordOPNsenseReadiness(ctx context.Context, request *v1.RecordOPNsenseReadinessRequest) (*v1.RecordOPNsenseReadinessResponse, error) {
	scope, err := s.nodeScope(ctx)
	if err != nil {
		return nil, err
	}
	var observation domain.SignedOPNsenseReadiness
	if !decodeRoutedObservation(request.GetSignedObservation(), &observation) {
		return nil, status.Error(codes.InvalidArgument, "invalid signed OPNsense readiness")
	}
	if observation.Observation.Permit.NodeRecoveryScope != scope {
		return nil, status.Error(codes.PermissionDenied, "node receipt scope is not authorized")
	}
	if err := s.writer.RecordOPNsenseReadiness(ctx, observation); err != nil {
		if errors.Is(err, domain.ErrOPNsenseReadiness) {
			return nil, status.Error(codes.FailedPrecondition, "OPNsense readiness verification failed")
		}
		return nil, status.Error(codes.Unavailable, "OPNsense readiness authority is unavailable")
	}
	return &v1.RecordOPNsenseReadinessResponse{}, nil
}

func (s *RoutedReceiptService) RecordOpenWrtBlockReceipt(ctx context.Context, request *v1.RecordOpenWrtBlockReceiptRequest) (*v1.RecordOpenWrtBlockReceiptResponse, error) {
	scope, err := s.nodeScope(ctx)
	if err != nil {
		return nil, err
	}
	var receipt domain.SignedOpenWrtBlockInstallation
	if !decodeRoutedObservation(request.GetSignedReceipt(), &receipt) {
		return nil, status.Error(codes.InvalidArgument, "invalid signed OpenWrt block receipt")
	}
	if receipt.Installation.Scope() != scope {
		return nil, status.Error(codes.PermissionDenied, "node receipt scope is not authorized")
	}
	if err := s.writer.RecordOpenWrtBlockInstallation(ctx, receipt); err != nil {
		if errors.Is(err, domain.ErrOpenWrtBlockReceipt) {
			return nil, status.Error(codes.FailedPrecondition, "OpenWrt block receipt verification failed")
		}
		return nil, status.Error(codes.Unavailable, "OpenWrt block receipt authority is unavailable")
	}
	return &v1.RecordOpenWrtBlockReceiptResponse{}, nil
}

func (s *RoutedReceiptService) RecordOpenWrtRoutedReceipt(ctx context.Context, request *v1.RecordOpenWrtRoutedReceiptRequest) (*v1.RecordOpenWrtRoutedReceiptResponse, error) {
	scope, err := s.nodeScope(ctx)
	if err != nil {
		return nil, err
	}
	var receipt domain.SignedOpenWrtRoutedInstallation
	if !decodeRoutedObservation(request.GetSignedReceipt(), &receipt) {
		return nil, status.Error(codes.InvalidArgument, "invalid signed OpenWrt routed receipt")
	}
	if receipt.Installation.Scope() != scope {
		return nil, status.Error(codes.PermissionDenied, "node receipt scope is not authorized")
	}
	if err := s.writer.RecordOpenWrtRoutedInstallation(ctx, receipt); err != nil {
		if errors.Is(err, domain.ErrOpenWrtRoutedReceipt) {
			return nil, status.Error(codes.FailedPrecondition, "OpenWrt routed receipt verification failed")
		}
		return nil, status.Error(codes.Unavailable, "OpenWrt routed receipt authority is unavailable")
	}
	return &v1.RecordOpenWrtRoutedReceiptResponse{}, nil
}

func (s *RoutedReceiptService) RecordOpenWrtPolicyReadiness(ctx context.Context, request *v1.RecordOpenWrtPolicyReadinessRequest) (*v1.RecordOpenWrtPolicyReadinessResponse, error) {
	scope, err := s.nodeScope(ctx)
	if err != nil {
		return nil, err
	}
	var observation domain.SignedOpenWrtPolicyReadiness
	if !decodeRoutedObservation(request.GetSignedObservation(), &observation) {
		return nil, status.Error(codes.InvalidArgument, "invalid signed OpenWrt policy readiness")
	}
	if observation.Observation.Permit.RecoveryScope() != scope {
		return nil, status.Error(codes.PermissionDenied, "node receipt scope is not authorized")
	}
	writer, ok := s.writer.(interface {
		RecordOpenWrtPolicyReadiness(context.Context, domain.SignedOpenWrtPolicyReadiness) error
	})
	if !ok {
		return nil, status.Error(codes.Unavailable, "OpenWrt policy readiness authority is unavailable")
	}
	if err := writer.RecordOpenWrtPolicyReadiness(ctx, observation); err != nil {
		if errors.Is(err, domain.ErrOpenWrtPolicyReadiness) {
			return nil, status.Error(codes.FailedPrecondition, "OpenWrt policy readiness verification failed")
		}
		return nil, status.Error(codes.Unavailable, "OpenWrt policy readiness authority is unavailable")
	}
	return &v1.RecordOpenWrtPolicyReadinessResponse{}, nil
}

func (s *RoutedReceiptService) RecordOPNsenseConflict(ctx context.Context, request *v1.RecordOPNsenseConflictRequest) (*v1.RecordOPNsenseConflictResponse, error) {
	scope, err := s.nodeScope(ctx)
	if err != nil {
		return nil, err
	}
	var conflict domain.SignedOPNsenseConflict
	if !decodeRoutedObservation(request.GetSignedConflict(), &conflict) {
		return nil, status.Error(codes.InvalidArgument, "invalid signed OPNsense conflict")
	}
	if conflict.Observation.Permit.NodeRecoveryScope != scope {
		return nil, status.Error(codes.PermissionDenied, "node receipt scope is not authorized")
	}
	if err := s.writer.RecordOPNsenseConflict(ctx, conflict); err != nil {
		if errors.Is(err, domain.ErrOPNsenseConflict) {
			return nil, status.Error(codes.FailedPrecondition, "OPNsense conflict verification failed")
		}
		return nil, status.Error(codes.Unavailable, "OPNsense conflict authority is unavailable")
	}
	return &v1.RecordOPNsenseConflictResponse{}, nil
}

func (s *RoutedReceiptService) nodeScope(ctx context.Context) (domain.NodeRecoveryScope, error) {
	if s.auth == nil {
		return domain.NodeRecoveryScope{}, status.Error(codes.Unimplemented, "static node receipts use the routed receipt listener")
	}
	principal, err := s.auth.Authenticate(ctx)
	if err != nil {
		return domain.NodeRecoveryScope{}, status.Error(codes.Unauthenticated, "node certificate required")
	}
	scope, permitted := s.principals[principal.ID]
	if !permitted {
		return scope, status.Error(codes.PermissionDenied, "node receipt scope is not authorized")
	}
	return scope, nil
}

func decodeRoutedObservation(raw []byte, out any) bool {
	return decodeCanonicalNodeMessage(raw, out, routedReceiptMessageLimit)
}

func decodeCanonicalNodeMessage(raw []byte, out any, limit int) bool {
	if len(raw) == 0 || len(raw) > limit || json.Unmarshal(raw, out) != nil {
		return false
	}
	canonical, err := json.Marshal(out)
	return err == nil && bytes.Equal(canonical, raw)
}

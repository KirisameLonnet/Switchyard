package work

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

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
	RecordEgressSwitchObservation(context.Context, domain.SignedEgressSwitchObservation) error
	RecordEgressSwitchAlert(context.Context, domain.SignedEgressSwitchAlert) error
	RecordEgressSwitchConflict(context.Context, domain.SignedEgressSwitchConflict) error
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
	enrolledNodes EnrolledCertificateLookup
	enrolledStage func(context.Context) (domain.NodeRecoveryScope, RoutedReceiptWriter, error)
	staticStage   func(context.Context, domain.NodeRecoveryScope) (RoutedReceiptWriter, error)
	// switchDirectives is the optional operator directive authority.
	switchDirectives EgressSwitchDirectiveAuthority
}

// WithStagedDependencies lets configured nodes verify dynamically enrolled
// dependencies. Configure it once, before registering the receipt service.
func (s *RoutedReceiptService) WithStagedDependencies(resolve func(context.Context, domain.NodeRecoveryScope) (RoutedReceiptWriter, error)) {
	s.staticStage = resolve
}

// EnrolledCertificateLookup resolves the node enrollment whose current
// certificate has this SHA-256 digest.
type EnrolledCertificateLookup func(context.Context, string) (domain.NodeEnrollment, error)

// WithEnrolledNodes additionally accepts the current enrolled certificate of a
// node whose scope is configured here, so that certificate rotation needs no
// configuration change. Configure it once, before registering the service.
func (s *RoutedReceiptService) WithEnrolledNodes(lookup EnrolledCertificateLookup) {
	s.enrolledNodes = lookup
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

// RecordEgressSwitch accepts an authorized local switch. It is evidence, not
// intent: the handler verifies the node scope and signature, and the writer
// appends it without touching any intent key.
func (s *RoutedReceiptService) RecordEgressSwitch(ctx context.Context, request *v1.RecordEgressSwitchRequest) (*v1.RecordEgressSwitchResponse, error) {
	scope, err := s.nodeScope(ctx)
	if err != nil {
		return nil, err
	}
	var observation domain.SignedEgressSwitchObservation
	if !decodeRoutedObservation(request.GetSignedObservation(), &observation) {
		return nil, status.Error(codes.InvalidArgument, "invalid signed egress switch observation")
	}
	o := observation.Observation
	if o.TenantID != scope.TenantID || o.NodeID != scope.NodeID || o.NamespaceID != scope.NamespaceID {
		return nil, status.Error(codes.PermissionDenied, "node switch scope is not authorized")
	}
	if err := s.writer.RecordEgressSwitchObservation(ctx, observation); err != nil {
		if expiredEgressSwitchRecord(err) {
			// An older sequence than the stored one is already superseded: the
			// delivery is a successful no-op, never a dead letter.
			return &v1.RecordEgressSwitchResponse{}, nil
		}
		return nil, egressSwitchError(err)
	}
	return &v1.RecordEgressSwitchResponse{}, nil
}

func (s *RoutedReceiptService) RecordEgressSwitchAlert(ctx context.Context, request *v1.RecordEgressSwitchAlertRequest) (*v1.RecordEgressSwitchAlertResponse, error) {
	scope, err := s.nodeScope(ctx)
	if err != nil {
		return nil, err
	}
	var alert domain.SignedEgressSwitchAlert
	if !decodeRoutedObservation(request.GetSignedAlert(), &alert) {
		return nil, status.Error(codes.InvalidArgument, "invalid signed egress switch alert")
	}
	a := alert.Alert
	if a.TenantID != scope.TenantID || a.NodeID != scope.NodeID || a.NamespaceID != scope.NamespaceID {
		return nil, status.Error(codes.PermissionDenied, "node alert scope is not authorized")
	}
	if err := s.writer.RecordEgressSwitchAlert(ctx, alert); err != nil {
		return nil, egressSwitchError(err)
	}
	return &v1.RecordEgressSwitchAlertResponse{}, nil
}

func (s *RoutedReceiptService) RecordEgressSwitchConflict(ctx context.Context, request *v1.RecordEgressSwitchConflictRequest) (*v1.RecordEgressSwitchConflictResponse, error) {
	scope, err := s.nodeScope(ctx)
	if err != nil {
		return nil, err
	}
	var conflict domain.SignedEgressSwitchConflict
	if !decodeRoutedObservation(request.GetSignedConflict(), &conflict) {
		return nil, status.Error(codes.InvalidArgument, "invalid signed egress switch conflict")
	}
	c := conflict.Conflict
	if c.TenantID != scope.TenantID || c.NodeID != scope.NodeID || c.NamespaceID != scope.NamespaceID {
		return nil, status.Error(codes.PermissionDenied, "node conflict scope is not authorized")
	}
	if err := s.writer.RecordEgressSwitchConflict(ctx, conflict); err != nil {
		return nil, egressSwitchError(err)
	}
	return &v1.RecordEgressSwitchConflictResponse{}, nil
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
	if scope, permitted := s.principals[principal.ID]; permitted {
		return scope, nil
	}
	denied := status.Error(codes.PermissionDenied, "node receipt scope is not authorized")
	digest, known := strings.CutPrefix(principal.ID, "mtls:v1:")
	if !known || s.enrolledNodes == nil {
		return domain.NodeRecoveryScope{}, denied
	}
	record, err := s.enrolledNodes(ctx, digest)
	if errors.Is(err, domain.ErrNodeEnrollmentDenied) {
		return domain.NodeRecoveryScope{}, denied
	}
	if err != nil {
		return domain.NodeRecoveryScope{}, status.Error(codes.Unavailable, "node enrollment authority is unavailable")
	}
	if record.State(time.Now()) != "connected" || record.CurrentCertificate.SHA256() != digest {
		return domain.NodeRecoveryScope{}, denied
	}
	for _, scope := range s.principals {
		if scope == record.Scope {
			return scope, nil
		}
	}
	return domain.NodeRecoveryScope{}, denied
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

// ExpiredEgressSwitchRecord reports a record older than the stored one. The
// authority re-exports it so the service can acknowledge it as a no-op.
type ExpiredEgressSwitchRecord interface{ ExpiredEgressSwitchRecord() bool }

func expiredEgressSwitchRecord(err error) bool {
	var expired ExpiredEgressSwitchRecord
	return errors.As(err, &expired) && expired.ExpiredEgressSwitchRecord()
}

// Domain validation errors are definitive. Storage and concurrency failures
// keep the evidence queued for retry.
func egressSwitchError(err error) error {
	switch err {
	case domain.ErrEgressSwitch, domain.ErrEgressSwitchDirective:
		return status.Error(codes.InvalidArgument, "node egress switch record verification failed")
	default:
		return status.Error(codes.Unavailable, "egress switch authority is unavailable")
	}
}

// EgressSwitchDirectiveAuthority issues and accepts the signed operator
// commands that pin one group or change its switching policy. It is optional:
// a deployment without it reports Unimplemented and nodes keep their last
// persisted directive.
type EgressSwitchDirectiveAuthority interface {
	ClaimEgressSwitchDirective(context.Context, domain.NodeRecoveryScope, string) (domain.SignedEgressSwitchGroupDirective, bool, error)
	RecordEgressSwitchDirective(context.Context, domain.NodeRecoveryScope, domain.SignedEgressSwitchGroupDirective, []byte) error
}

// egressDirectiveScope resolves the authenticated node, preferring the
// dynamically enrolled listener so both static and enrolled nodes can use the
// operator directives.
func (s *RoutedReceiptService) egressDirectiveScope(ctx context.Context) (domain.NodeRecoveryScope, error) {
	if s.enrolledStage != nil {
		scope, _, err := s.enrolledStage(ctx)
		return scope, err
	}
	return s.nodeScope(ctx)
}

// WithEgressSwitchDirectives attaches the operator directive authority.
func (s *RoutedReceiptService) WithEgressSwitchDirectives(authority EgressSwitchDirectiveAuthority) {
	s.switchDirectives = authority
}

func (s *RoutedReceiptService) ClaimEgressSwitchDirective(ctx context.Context, request *v1.ClaimEgressSwitchDirectiveRequest) (*v1.ClaimEgressSwitchDirectiveResponse, error) {
	scope, err := s.egressDirectiveScope(ctx)
	if err != nil {
		return nil, err
	}
	if s.switchDirectives == nil {
		return nil, status.Error(codes.Unimplemented, "operator egress switch directives are not configured")
	}
	if len(request.GetPlanHash()) != 64 {
		return nil, status.Error(codes.InvalidArgument, "a plan hash is required")
	}
	directive, found, err := s.switchDirectives.ClaimEgressSwitchDirective(ctx, scope, request.GetPlanHash())
	if err != nil {
		return nil, egressSwitchError(err)
	}
	if !found {
		return &v1.ClaimEgressSwitchDirectiveResponse{}, nil
	}
	raw, err := json.Marshal(directive)
	if err != nil {
		return nil, status.Error(codes.Internal, "egress switch directive unavailable")
	}
	return &v1.ClaimEgressSwitchDirectiveResponse{Directive: raw}, nil
}

func (s *RoutedReceiptService) ReportEgressSwitchDirective(ctx context.Context, request *v1.ReportEgressSwitchDirectiveRequest) (*v1.ReportEgressSwitchDirectiveResponse, error) {
	scope, err := s.egressDirectiveScope(ctx)
	if err != nil {
		return nil, err
	}
	if s.switchDirectives == nil {
		return nil, status.Error(codes.Unimplemented, "operator egress switch directives are not configured")
	}
	var directive domain.SignedEgressSwitchGroupDirective
	if !decodeRoutedObservation(request.GetDirective(), &directive) ||
		directive.Directive.RecoveryScope() != scope {
		return nil, status.Error(codes.InvalidArgument, "invalid egress switch directive receipt")
	}
	var receipt domain.SignedEgressSwitchDirectiveReceipt
	if !decodeRoutedObservation(request.GetReceipt(), &receipt) {
		return nil, status.Error(codes.InvalidArgument, "an applied directive receipt is required")
	}
	if err := s.switchDirectives.RecordEgressSwitchDirective(ctx, scope, directive, request.GetReceipt()); err != nil {
		return nil, egressSwitchError(err)
	}
	return &v1.ReportEgressSwitchDirectiveResponse{}, nil
}

package nodeenrollment

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"
	"time"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
)

type Store interface {
	CreateNodeEnrollment(context.Context, string, domain.AuthFencePreconditions, domain.NodeEnrollmentSpec, string) (domain.NodeEnrollment, bool, error)
	ReadAuthorizedNodeEnrollment(context.Context, string, string, string, domain.AuthFencePreconditions) (domain.NodeEnrollment, bool, error)
	CancelNodeEnrollment(context.Context, string, string, string, domain.AuthFencePreconditions) (domain.NodeEnrollment, error)
	RedeemNodeEnrollment(context.Context, string, string, string, domain.NodeEnrollmentPlatform, string, string, func(domain.NodeRecoveryScope) (domain.EnrolledNodeCertificate, error)) (domain.NodeEnrollment, error)
	RotateEnrolledNodeCertificate(context.Context, string, string, func(domain.NodeRecoveryScope) (domain.EnrolledNodeCertificate, error)) (domain.NodeEnrollment, error)
}

type Authorizer interface {
	AuthorizeNodeEnrollment(context.Context, string, string) (controller.CommitAuthorization, error)
}

type Service struct {
	v1.UnimplementedNodeBootstrapServiceServer
	auth                 inventory.Authenticator
	nodeAuth             inventory.Authenticator
	authorize            Authorizer
	store                Store
	issuer               *Issuer
	origin               string
	endpoint             string
	packages             *Packages
	grantInventoryAccess func(context.Context, string, domain.NodeEnrollmentSpec) error
}

func New(auth, nodeAuth inventory.Authenticator, authorize Authorizer, store Store, issuer *Issuer, origin, endpoint string) (*Service, error) {
	if auth == nil || nodeAuth == nil || authorize == nil || store == nil || issuer == nil || origin == "" || endpoint == "" {
		return nil, errors.New("node enrollment service configuration is incomplete")
	}
	return &Service{auth: auth, nodeAuth: nodeAuth, authorize: authorize, store: store, issuer: issuer, origin: origin, endpoint: endpoint}, nil
}

func (s *Service) WithPackages(packages *Packages) {
	s.packages = packages
}

func (s *Service) WithInventoryAccess(grant func(context.Context, string, domain.NodeEnrollmentSpec) error) {
	s.grantInventoryAccess = grant
}

func (s *Service) Close() {
	s.packages.Close()
}

func (s *Service) authorizeUser(ctx context.Context, tenant string) (string, domain.AuthFencePreconditions, error) {
	var empty domain.AuthFencePreconditions
	principal, err := s.auth.Authenticate(ctx)
	if errors.Is(err, inventory.ErrUnauthenticated) || err == nil && principal.ID == "" {
		return "", empty, kerrors.Unauthorized("UNAUTHENTICATED", "Authentication is required")
	}
	if err != nil {
		return "", empty, kerrors.ServiceUnavailable("AUTHENTICATION_UNAVAILABLE", "Authentication is unavailable")
	}
	fence, err := s.authorizeActor(ctx, principal.ID, tenant)
	return principal.ID, fence, err
}

func (s *Service) authorizeActor(ctx context.Context, actor, tenant string) (domain.AuthFencePreconditions, error) {
	grant, err := s.authorize.AuthorizeNodeEnrollment(ctx, actor, tenant)
	if err != nil {
		return domain.AuthFencePreconditions{}, enrollmentError(err)
	}
	use := domain.AuthUseRequest{TenantID: tenant, ActorID: actor, ResourceID: tenant, Operation: domain.AuthOperationNodeEnrollment}
	fence, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, use, grant.Decision)
	if err != nil {
		return domain.AuthFencePreconditions{}, enrollmentError(err)
	}
	return fence, nil
}

func (s *Service) CreateNodeEnrollment(ctx context.Context, req *v1.CreateNodeEnrollmentRequest) (*v1.CreateNodeEnrollmentResponse, error) {
	spec := domain.NodeEnrollmentSpec{TenantID: req.GetTenantId(), Alias: req.GetNodeAlias(), NamespaceID: req.GetNamespaceId(), Platform: platform(req.GetPlatform()), OperationID: req.GetOperationId()}
	if !spec.Valid() {
		return nil, enrollmentError(domain.ErrNodeEnrollmentInvalid)
	}
	actor, fence, err := s.authorizeUser(ctx, spec.TenantID)
	if err != nil {
		return nil, err
	}
	if s.grantInventoryAccess != nil {
		if err := s.grantInventoryAccess(ctx, actor, spec); err != nil {
			return nil, enrollmentError(err)
		}
		// Publishing the node's grants advances the tenant fence. Refresh
		// authorization under the session lease already held by this request.
		fence, err = s.authorizeActor(ctx, actor, spec.TenantID)
		if err != nil {
			return nil, err
		}
	}
	var raw [domain.NodeEnrollmentCredentialLen]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, enrollmentError(err)
	}
	credential := base64.RawURLEncoding.EncodeToString(raw[:])
	clear(raw[:])
	hash, err := domain.NodeEnrollmentCredentialHash(credential)
	if err != nil {
		return nil, enrollmentError(err)
	}
	record, created, err := s.store.CreateNodeEnrollment(ctx, actor, fence, spec, hash)
	if err != nil {
		return nil, enrollmentError(err)
	}
	if !created {
		credential = ""
	}
	response := &v1.CreateNodeEnrollmentResponse{Enrollment: enrollmentView(record, false), Credential: credential, ControllerUrl: s.origin}
	if s.packages != nil {
		response.Packages = s.packages.forPlatform(spec.Platform)
		response.ControllerCaPem = s.packages.caPEM
	}
	return response, nil
}

func (s *Service) GetNodeEnrollment(ctx context.Context, req *v1.GetNodeEnrollmentRequest) (*v1.NodeEnrollmentView, error) {
	if !validRequestScope(req.GetTenantId(), req.GetEnrollmentId()) {
		return nil, enrollmentError(domain.ErrNodeEnrollmentInvalid)
	}
	actor, fence, err := s.authorizeUser(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	record, ready, err := s.store.ReadAuthorizedNodeEnrollment(ctx, req.GetTenantId(), req.GetEnrollmentId(), actor, fence)
	if err != nil {
		return nil, enrollmentError(err)
	}
	return enrollmentView(record, ready), nil
}

func (s *Service) CancelNodeEnrollment(ctx context.Context, req *v1.CancelNodeEnrollmentRequest) (*v1.NodeEnrollmentView, error) {
	if !validRequestScope(req.GetTenantId(), req.GetEnrollmentId()) {
		return nil, enrollmentError(domain.ErrNodeEnrollmentInvalid)
	}
	actor, fence, err := s.authorizeUser(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	record, err := s.store.CancelNodeEnrollment(ctx, req.GetTenantId(), req.GetEnrollmentId(), actor, fence)
	if err != nil {
		return nil, enrollmentError(err)
	}
	return enrollmentView(record, false), nil
}

func (s *Service) RedeemNodeEnrollment(ctx context.Context, req *v1.RedeemNodeEnrollmentRequest) (*v1.NodeCredential, error) {
	kind := platform(req.GetPlatform())
	if kind == "" || !domain.ValidNodeEnrollmentClaim(req.GetTenantId(), req.GetEnrollmentId(), kind, req.GetCsrDer(), req.GetReceiptPublicKey(), req.GetReceiptKeyProof()) {
		return nil, enrollmentError(domain.ErrNodeEnrollmentInvalid)
	}
	hash, err := domain.NodeEnrollmentCredentialHash(req.GetCredential())
	if err != nil {
		return nil, enrollmentError(err)
	}
	csrHash, issue, err := s.issuer.PrepareCSR(req.GetCsrDer())
	if err != nil {
		return nil, enrollmentError(err)
	}
	rawKey := base64.RawURLEncoding.EncodeToString(req.GetReceiptPublicKey())
	record, err := s.store.RedeemNodeEnrollment(ctx, req.GetTenantId(), req.GetEnrollmentId(), hash, kind, rawKey, csrHash, issue)
	if err != nil {
		return nil, enrollmentError(err)
	}
	return s.credentialView(record), nil
}

func (s *Service) RotateNodeCredential(ctx context.Context, req *v1.RotateNodeCredentialRequest) (*v1.NodeCredential, error) {
	principal, err := s.nodeAuth.Authenticate(ctx)
	digest, ok := strings.CutPrefix(principal.ID, "mtls:v1:")
	if err != nil || !ok {
		return nil, status.Error(codes.Unauthenticated, "Node certificate is required")
	}
	if req == nil || len(req.ProtoReflect().GetUnknown()) != 0 {
		return nil, status.Error(codes.InvalidArgument, "Node certificate request is invalid")
	}
	csrHash, issue, err := s.issuer.PrepareCSR(req.GetCsrDer())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "Node certificate request is invalid")
	}
	record, err := s.store.RotateEnrolledNodeCertificate(ctx, digest, csrHash, issue)
	switch {
	case errors.Is(err, domain.ErrNodeEnrollmentDenied):
		return nil, status.Error(codes.PermissionDenied, "Node credential is not authorized")
	case errors.Is(err, domain.ErrNodeEnrollmentConflict):
		return nil, status.Error(codes.Aborted, "Node credential changed")
	case err != nil:
		return nil, status.Error(codes.Unavailable, "Rotation result is unavailable")
	}
	return s.credentialView(record), nil
}

func validRequestScope(tenant, id string) bool {
	q := domain.InventoryCatalogQuery{TenantID: tenant, Kind: domain.InventoryCatalogNodes}
	return q.Valid() && domain.ValidNodeEnrollmentID(id)
}

func enrollmentError(err error) error {
	switch {
	case errors.Is(err, domain.ErrNodeEnrollmentInvalid), errors.Is(err, controller.ErrInvalidRequest):
		return kerrors.BadRequest("INVALID_REQUEST", "Node enrollment request is invalid")
	case errors.Is(err, domain.ErrNodeEnrollmentDenied), errors.Is(err, controller.ErrForbidden):
		return kerrors.Forbidden("PERMISSION_DENIED", "Node enrollment is not available")
	case errors.Is(err, controller.ErrAuthorizationChanged), errors.Is(err, domain.ErrNodeEnrollmentConflict):
		return kerrors.Conflict("ENROLLMENT_CHANGED", "Node enrollment changed")
	case errors.Is(err, controller.ErrAuthorizationUnknown):
		return kerrors.ServiceUnavailable("AUTHORIZATION_UNAVAILABLE", "Authorization is unavailable")
	default:
		return kerrors.ServiceUnavailable("OUTCOME_UNKNOWN", "Node enrollment result is unavailable")
	}
}

func platform(value v1.NodeEnrollmentPlatform) domain.NodeEnrollmentPlatform {
	switch value {
	case v1.NodeEnrollmentPlatform_NODE_ENROLLMENT_PLATFORM_LINUX:
		return domain.NodeEnrollmentLinux
	case v1.NodeEnrollmentPlatform_NODE_ENROLLMENT_PLATFORM_OPENWRT:
		return domain.NodeEnrollmentOpenWrt
	case v1.NodeEnrollmentPlatform_NODE_ENROLLMENT_PLATFORM_OPNSENSE:
		return domain.NodeEnrollmentOPNsense
	default:
		return ""
	}
}

func protoPlatform(value domain.NodeEnrollmentPlatform) v1.NodeEnrollmentPlatform {
	switch value {
	case domain.NodeEnrollmentLinux:
		return v1.NodeEnrollmentPlatform_NODE_ENROLLMENT_PLATFORM_LINUX
	case domain.NodeEnrollmentOpenWrt:
		return v1.NodeEnrollmentPlatform_NODE_ENROLLMENT_PLATFORM_OPENWRT
	case domain.NodeEnrollmentOPNsense:
		return v1.NodeEnrollmentPlatform_NODE_ENROLLMENT_PLATFORM_OPNSENSE
	default:
		return v1.NodeEnrollmentPlatform_NODE_ENROLLMENT_PLATFORM_UNSPECIFIED
	}
}

func enrollmentView(n domain.NodeEnrollment, ready bool) *v1.NodeEnrollmentView {
	result := &v1.NodeEnrollmentView{EnrollmentId: n.ID, TenantId: n.Scope.TenantID, NodeId: n.Scope.NodeID, NamespaceId: n.Scope.NamespaceID,
		NodeAlias: n.Spec.Alias, Platform: protoPlatform(n.Spec.Platform), State: n.State(time.Now()), ExpiresAt: n.ExpiresAt.UTC().Format(time.RFC3339)}
	if n.CurrentCertificate != nil {
		result.CredentialExpiresAt = n.CurrentCertificate.ExpiresAt.UTC().Format(time.RFC3339)
	}
	if result.State == "connected" && ready {
		result.State = "ready"
	}
	return result
}

func (s *Service) credentialView(n domain.NodeEnrollment) *v1.NodeCredential {
	cert := n.CurrentCertificate
	return &v1.NodeCredential{TenantId: n.Scope.TenantID, NodeId: n.Scope.NodeID, NamespaceId: n.Scope.NamespaceID,
		AuthorityId: n.Authority.ID, AuthorityEpoch: n.Authority.Epoch, AuthorityGeneration: n.Authority.Generation,
		InventoryEndpoint: s.endpoint, CertificatePem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.DER})), ExpiresAt: cert.ExpiresAt.UTC().Format(time.RFC3339)}
}

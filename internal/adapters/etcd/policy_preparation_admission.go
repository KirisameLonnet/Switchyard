package etcd

import (
	"context"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func policyPreparationPlatform(inputs domain.CompilationInputs) domain.NodeEnrollmentPlatform {
	switch version, _ := compiler.ReleaseCompilerVersion(inputs.Capabilities); version {
	case compiler.OpenWrtPolicyReleaseCompiler:
		return domain.NodeEnrollmentOpenWrt
	case compiler.OPNsensePolicyReleaseCompiler:
		return domain.NodeEnrollmentOPNsense
	case compiler.LinuxDevicePolicyReleaseCompiler, compiler.LinuxDevicePolicySelectorReleaseCompiler:
		return domain.NodeEnrollmentLinux
	default:
		return ""
	}
}

func (s *Store) admitPolicyPreparation(ctx context.Context, scope domain.NodeRecoveryScope, platform domain.NodeEnrollmentPlatform, dynamic bool) (*domain.PolicyPreparationAdmission, []clientv3.Cmp, error) {
	if _, static := s.writer.head.routedSigner(scope); static {
		return nil, nil, nil
	}
	if !dynamic {
		return nil, nil, domain.ErrNodeEnrollmentDenied
	}
	record, _, err := s.nodeEnrollmentForScope(ctx, scope)
	if err != nil {
		return nil, nil, err
	}
	if platform == "" {
		platform = record.Spec.Platform
	}
	admission := &domain.PolicyPreparationAdmission{Authority: s.IdentityAuthority(), EnrollmentID: record.ID,
		CertificateSHA256: record.CurrentCertificate.SHA256(), Platform: platform}
	_, guards, err := s.policyPreparationSigner(ctx, scope, admission, "")
	if err != nil {
		return nil, nil, err
	}
	return admission, guards, nil
}

// policyPreparationSigner verifies an exact per-job admission. The dynamic
// signing key remains scoped to preparation and is unavailable to installers.
func (s *Store) policyPreparationSigner(ctx context.Context, scope domain.NodeRecoveryScope, admission *domain.PolicyPreparationAdmission, certificate string) (domain.NodeRecoverySigner, []clientv3.Cmp, error) {
	var empty domain.NodeRecoverySigner
	staticSigner, static := s.writer.head.routedSigner(scope)
	if admission == nil {
		if !static || certificate != "" {
			return empty, nil, domain.ErrNodeEnrollmentDenied
		}
		return staticSigner, nil, nil
	}
	if static || !admission.ValidFor(scope) || admission.Authority != s.IdentityAuthority() ||
		certificate != "" && certificate != admission.CertificateSHA256 {
		return empty, nil, domain.ErrNodeEnrollmentDenied
	}
	node, guards, err := s.nodeEnrollmentForCertificate(ctx, admission.CertificateSHA256)
	if err != nil {
		return empty, nil, err
	}
	if node.Scope != scope || node.ID != admission.EnrollmentID || node.Authority != admission.Authority || node.Spec.Platform != admission.Platform ||
		node.CurrentCertificate == nil || node.CurrentCertificate.SHA256() != admission.CertificateSHA256 ||
		node.State(time.Now()) != "connected" {
		return empty, nil, domain.ErrNodeEnrollmentDenied
	}
	return node.ReceiptSigner(), guards, nil
}

func (s *Store) admitPolicyPreparationRPC(ctx context.Context, scope domain.NodeRecoveryScope, admission *domain.PolicyPreparationAdmission, certificate string) (domain.NodeRecoverySigner, []clientv3.Cmp, error) {
	if (certificate == "") != (admission == nil) {
		return domain.NodeRecoverySigner{}, nil, domain.ErrNodeEnrollmentDenied
	}
	return s.policyPreparationSigner(ctx, scope, admission, certificate)
}

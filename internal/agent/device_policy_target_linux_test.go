//go:build linux

package agent

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxroute"
)

func TestSignOpenWrtTargetLeaseRejection(t *testing.T) {
	digest := strings.Repeat("a", 64)
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node-" + digest, NamespaceID: "root"}
	authority := domain.IdentityAuthority{ID: "authority", Epoch: "epoch", Generation: 1}
	now := time.Now().UTC()
	challenge := domain.DevicePolicyTargetChallenge{ID: digest, Scope: scope, ResourceID: domain.EnrolledPolicyTargetResourceID(scope),
		Authority: authority, IssuedAt: now, ExpiresAt: now.Add(domain.DevicePolicyTargetChallengeLifetime),
		Admission: &domain.PolicyPreparationAdmission{EnrollmentID: digest, CertificateSHA256: digest, Platform: domain.NodeEnrollmentOpenWrt, Authority: authority}}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	check := OpenWrtTargetCheckFailed(domain.OpenWrtTargetRouteLease, errors.Join(linuxroute.ErrNetifdPath, errors.New("untrusted native address")))
	proof, err := SignOpenWrtTargetFailure(challenge, check, private)
	if err != nil || !proof.Verify(challenge, domain.NodeRecoverySigner{Scope: scope, PublicKey: base64.RawURLEncoding.EncodeToString(public)}) ||
		proof.Result.FailureCode != domain.OpenWrtTargetRouteLease || proof.Result.FailureSummary != domain.OpenWrtTargetFailureSummary(domain.OpenWrtTargetRouteLease) ||
		len(proof.Result.OpenWrt) != 0 {
		t.Fatalf("route-lease rejection did not produce a bounded verified reason: %v", err)
	}
	forged := proof.Result
	forged.FailureSummary = "unsafe local error"
	if _, err := domain.SignDevicePolicyTargetResult(forged, private); !errors.Is(err, domain.ErrDevicePolicyTargetProof) {
		t.Fatalf("untrusted failure summary was signable: %v", err)
	}
}

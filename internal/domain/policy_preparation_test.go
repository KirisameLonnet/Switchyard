package domain

import (
	"crypto/ed25519"
	"net/netip"
	"strings"
	"testing"
)

func TestOpenWrtTerminalPreparationSignsScopedFailureSummary(t *testing.T) {
	digest := strings.Repeat("a", 64)
	scope := NodeRecoveryScope{TenantID: "tenant", NodeID: "node-" + digest, NamespaceID: "root"}
	resource := EnrolledPolicyTargetResourceID(scope)
	job := PolicyPreparationJob{JobID: digest, Scope: scope, ResourceID: resource, ActorID: "operator",
		OperationID: "preflight", InputsSHA256: digest, Candidate: []byte("{}"),
		Baseline: CompilationInputs{TenantID: scope.TenantID, ResourceID: resource, Generation: 1},
		OpenWrtMesh: &OpenWrtMeshPreparation{SubjectID: "client", EgressID: "registered-" + digest,
			IngressNetwork: "wg_site", EgressNetwork: "tun2", PeerDigest: digest,
			Source: netip.MustParseAddr("192.0.2.12"), Destination: netip.MustParseAddr("203.0.113.90"),
			Gateway: netip.MustParseAddr("198.51.100.10"), Table: 22000, Protocol: 6, Port: 80},
		Admission: &PolicyPreparationAdmission{EnrollmentID: digest, CertificateSHA256: digest,
			Platform: NodeEnrollmentOpenWrt, Authority: IdentityAuthority{ID: "authority", Epoch: "epoch", Generation: 1}}}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := SignPolicyPreparationResult(job, nil, OpenWrtTerminalLease, private)
	if err != nil || !proof.Verify(job, public) || proof.Result.FailureSummary == "" {
		t.Fatalf("signed terminal failure is not admissible: %v", err)
	}
	altered := proof
	altered.Result.FailureSummary = "value supplied outside the signed diagnostic"
	if altered.Verify(job, public) {
		t.Fatal("an altered failure summary was admitted")
	}
	if _, err := SignPolicyPreparationResult(job, []byte("{}"), OpenWrtTerminalLease, private); err == nil {
		t.Fatal("a failed preparation authorized capabilities")
	}
	plain := job
	plain.OpenWrtMesh, plain.Admission = nil, nil
	if _, err := SignPolicyPreparationResult(plain, nil, OpenWrtTerminalLease, private); err == nil {
		t.Fatal("a different preparation scope admitted an OpenWrt terminal failure")
	}
	legacy, err := SignPolicyPreparationResult(job, nil, "native-preflight-failed", private)
	if err != nil || !legacy.Verify(job, public) || legacy.Result.FailureSummary != "" {
		t.Fatalf("legacy signed rejection no longer validates: %v", err)
	}
}

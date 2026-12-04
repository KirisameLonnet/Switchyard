package domain

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestPFContinuationOnlyAcceptsExactStagedPredecessor(t *testing.T) {
	old, key, signer, at := legacyPFActivation(t, "node-"+strings.Repeat("b", 64))
	next := old.Receipt.Permit.Assignment
	next.Fence++
	next.ExpectedRevision = next.Release.Revision
	next.PredecessorDigest, _ = old.Digest()
	next.PFContinuation = PFRouteContinuation{
		InputGeneration: 2, PlanHash: strings.Repeat("c", 64), RetainedMeshDigest: strings.Repeat("d", 64),
		LocalRelease: RouteStageRelease{ResourceID: EnrolledPolicyTargetResourceID(next.Scope), WorkID: "work-" + strings.Repeat("b", 64),
			Revision: 1, InputGeneration: 2, PlanHash: strings.Repeat("e", 64), ArtifactDigest: strings.Repeat("f", 64)},
	}
	if err := next.VerifyPredecessor(old, signer); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		mutate func(*RouteStageAssignment)
	}{
		{"absent continuation", func(a *RouteStageAssignment) { a.PFContinuation = PFRouteContinuation{} }},
		{"same input generation", func(a *RouteStageAssignment) { a.PFContinuation.InputGeneration = a.Release.InputGeneration }},
		{"same fence", func(a *RouteStageAssignment) { a.Fence-- }},
		{"scope", func(a *RouteStageAssignment) { a.Scope.NodeID = "other" }},
		{"takeover", func(a *RouteStageAssignment) { a.TakeoverDigest = strings.Repeat("a", 64) }},
		{"new public input generation", func(a *RouteStageAssignment) { a.Release.InputGeneration++; a.PFContinuation.InputGeneration++ }},
		{"other public plan", func(a *RouteStageAssignment) { a.Release.PlanHash = strings.Repeat("e", 64) }},
		{"other public work", func(a *RouteStageAssignment) { a.Release.WorkID = "work-" + strings.Repeat("e", 64) }},
		{"unrelated local policy", func(a *RouteStageAssignment) { a.PFContinuation.LocalRelease.ResourceID = "other-local-policy" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			a := next
			test.mutate(&a)
			if a.VerifyPredecessor(old, signer) == nil {
				t.Fatal("mutated continuation was admitted")
			}
		})
	}

	failed := old.Receipt
	failed.ObservationDigest, failed.JournalDigest = "", ""
	failed.FailureCode = OPNsenseActivationDeadline
	failed.FailureSummary = OPNsenseActivationFailureSummary(failed.FailureCode)
	failure, err := SignRouteStageReceipt(failed, key)
	if err != nil {
		t.Fatal(err)
	}
	fromFailure := next
	fromFailure.PredecessorDigest, _ = failure.Digest()
	if fromFailure.VerifyPredecessor(failure, signer) == nil {
		t.Fatal("a signed failure substituted for a successful activation")
	}

	staged := old.Receipt
	staged.Permit.Assignment = next
	staged.ObservedAt = at.Add(2 * time.Second).Format(time.RFC3339Nano)
	signed, err := SignRouteStageReceipt(staged, key)
	if err != nil {
		t.Fatal(err)
	}
	localProof := StagedPFLocalProof{Activation: signed}
	if localProof.Verify(next, signer) != nil {
		t.Fatal("the exact staged activation did not prove local installation")
	}
	if (StagedPFLocalProof{Activation: old}).Verify(old.Receipt.Permit.Assignment, signer) == nil {
		t.Fatal("a legacy staged release with no local publication proved one")
	}
	replaced := next
	replaced.PFContinuation.LocalRelease.Revision++
	if localProof.Verify(replaced, signer) == nil {
		t.Fatal("the same activation proved another local revision")
	}
	mutated := localProof
	mutated.Activation.Receipt.Permit.Assignment.PFContinuation.RetainedMeshDigest = strings.Repeat("f", 64)
	if mutated.Verify(mutated.Activation.Receipt.Permit.Assignment, signer) == nil {
		t.Fatal("a modified continuation field retained its signature")
	}

	legacy, err := SignOPNsenseInstallation(OPNsenseInstallation{
		SchemaVersion: OPNsenseReceiptVersion, AuthorityID: next.AuthorityID,
		Permit:      OPNsensePlanPermit{NodeRecoveryScope: next.Scope, OperationID: "standalone"},
		RulesDigest: strings.Repeat("f", 64), ManagementDigest: strings.Repeat("e", 64),
	}, key)
	if err != nil || legacy.Verify(next.AuthorityID, signer) != nil {
		t.Fatal("legacy installation fixture is invalid", err)
	}
	legacyRaw, _ := json.Marshal(legacy)
	var stagedFromLegacy StagedPFLocalProof
	if err := json.Unmarshal(legacyRaw, &stagedFromLegacy); err != nil || stagedFromLegacy.Verify(next, signer) == nil {
		t.Fatal("a standalone receipt was accepted as staged-local", err)
	}
	stagedRaw, _ := json.Marshal(localProof)
	var legacyFromStaged SignedOPNsenseInstallation
	if err := json.Unmarshal(stagedRaw, &legacyFromStaged); err != nil || legacyFromStaged.Verify(next.AuthorityID, signer) == nil {
		t.Fatal("a staged-local receipt was accepted as standalone", err)
	}
}

func TestPFContinuationCapabilityRequiresCurrentSignedDeclaration(t *testing.T) {
	old, key, signer, at := legacyPFActivation(t)
	a := old.Receipt.Permit.Assignment
	advert := InventoryObservation{SchemaVersion: InventoryObservationVersion, AuthorityID: a.AuthorityID,
		AuthorityEpoch: a.Epoch, AuthorityGeneration: a.AuthorityGeneration,
		Scope:  InventoryObservationScope{NodeRecoveryScope: a.Scope, IngressPointID: "lan"},
		Source: InventorySource{Kind: InventoryOPNsenseConfigd, NativeKey: "root"},
		BootID: "2b7fb0af-85df-419d-83b9-75ff4f104084", Sequence: 1, ObservedAt: at.Format(time.RFC3339Nano),
		Snapshot: InventorySnapshot{Complete: true, Visibility: SubjectVisibilityUnknown, Interfaces: []InventoryInterface{}},
	}
	sign := func(o InventoryObservation) SignedInventoryObservation {
		var err error
		o.SnapshotHash, err = o.Snapshot.Hash()
		if err != nil {
			t.Fatal(err)
		}
		signed, err := SignInventoryObservation(o, key)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	legacy := sign(advert)
	if err := CheckPFContinuationCapability(legacy, signer, a.AuthorityID, a.Epoch, a.AuthorityGeneration, at); err != ErrPFContinuationCapability {
		t.Fatalf("legacy agents must receive an explicit refusal: %v", err)
	}
	advert.Snapshot.PFContinuationVersion = PFRouteContinuationVersion
	current := sign(advert)
	if err := CheckPFContinuationCapability(current, signer, a.AuthorityID, a.Epoch, a.AuthorityGeneration, at); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"stale", "different epoch", "different generation", "different scope", "unsigned version", "unknown version"} {
		t.Run(name, func(t *testing.T) {
			signed, registered, now := current, signer, at
			epoch, generation := a.Epoch, a.AuthorityGeneration
			switch name {
			case "stale":
				now = at.Add(InventorySnapshotLifetime + time.Second)
			case "different epoch":
				epoch = "new-epoch"
			case "different generation":
				generation++
			case "different scope":
				registered.Scope.NodeID = "other"
			case "unsigned version":
				signed = legacy
				signed.Observation.Snapshot.PFContinuationVersion = PFRouteContinuationVersion
			case "unknown version":
				other := advert
				other.Snapshot.PFContinuationVersion++
				signed = sign(other)
			}
			if err := CheckPFContinuationCapability(signed, registered, a.AuthorityID, epoch, generation, now); err != ErrPFContinuationCapability {
				t.Fatalf("unsafe capability declaration changed emission eligibility: %v", err)
			}
		})
	}
}

func TestLegacyPFStageReceiptWireRemainsExact(t *testing.T) {
	proof, key, signer, _ := legacyPFActivation(t)
	permit := proof.Receipt.Permit
	a := permit.Assignment
	d := strings.Repeat("a", 64)
	// Frozen pre-continuation JSON layout, including existing optional fields.
	legacyAssignment := fmt.Sprintf(`{"scope":{"tenantId":"tenant","nodeId":"pf","namespaceId":"root"},"platform":"opnsense","authorityId":"authority","epoch":"epoch","authorityGeneration":1,"assignmentFence":1,"release":{"resourceId":"mesh","workId":"work-%s","revision":1,"inputGeneration":1,"planHash":"%s","artifactSha256":"%s"},"projectedArtifactSha256":"%s","expectedRevision":0}`, d, d, d, d)
	wire := fmt.Sprintf(`{"schemaVersion":"switchyard.route-stage-receipt.v2","permit":{"schemaVersion":"switchyard.route-stage-permit.v2","assignment":%s,"target":{"scope":{"tenantId":"tenant","nodeId":"pf","namespaceId":"root"},"platform":"opnsense","stepId":"%s","stage":"activate-ingress","programSha256":"%s"},"attemptFence":1,"operationId":"legacy","issuedAt":"2026-12-04T08:00:00Z","expiresAt":"2026-12-04T08:00:24Z"},"observedAt":"2026-12-04T08:00:01Z","observationSha256":"%s","journalSha256":"%s"}`, legacyAssignment, d, d, d, d)
	raw, err := json.Marshal(proof.Receipt)
	if err != nil || !bytes.Equal(raw, []byte(wire)) {
		t.Fatalf("legacy wire changed:\n%s\n%s", raw, wire)
	}
	legacySignature := base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(wire)))
	if proof.Signature != legacySignature || proof.Verify(permit, signer) != nil {
		t.Fatal("legacy signed bytes or signature verification changed")
	}
	next := a
	next.Fence, next.ExpectedRevision, next.Release.Revision = 2, a.Release.Revision, a.Release.Revision+1
	next.PredecessorDigest, _ = proof.Digest()
	next.Release.WorkID = "work-" + strings.Repeat("b", 64)
	nextRaw, err := json.Marshal(next)
	forwardWire := strings.Replace(legacyAssignment, `"assignmentFence":1`, `"assignmentFence":2`, 1)
	forwardWire = strings.Replace(forwardWire, `"revision":1`, `"revision":2`, 1)
	forwardWire = strings.Replace(forwardWire, "work-"+d, next.Release.WorkID, 1)
	forwardWire = strings.Replace(forwardWire, `"expectedRevision":0}`, fmt.Sprintf(`"expectedRevision":1,"predecessorReceiptSha256":"%s"}`, next.PredecessorDigest), 1)
	if err != nil || !bytes.Equal(nextRaw, []byte(forwardWire)) || next.VerifyPredecessor(proof, signer) != nil {
		t.Fatal("normal forward publication changed")
	}
}

func legacyPFActivation(t *testing.T, enrolledNode ...string) (SignedRouteStageReceipt, ed25519.PrivateKey, NodeRecoverySigner, time.Time) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	scope := NodeRecoveryScope{TenantID: "tenant", NodeID: "pf", NamespaceID: "root"}
	if len(enrolledNode) != 0 {
		scope.NodeID = enrolledNode[0]
	}
	d := strings.Repeat("a", 64)
	assignment := RouteStageAssignment{Scope: scope, Platform: "opnsense", AuthorityID: "authority", Epoch: "epoch",
		AuthorityGeneration: 1, Fence: 1, Release: RouteStageRelease{ResourceID: "mesh", WorkID: "work-" + d,
			Revision: 1, InputGeneration: 1, PlanHash: d, ArtifactDigest: d}, ProjectedArtifactDigest: d}
	at := time.Date(2026, 12, 4, 8, 0, 0, 0, time.UTC)
	permit := RouteStagePermit{SchemaVersion: RouteStagePermitVersion, Assignment: assignment,
		Target:       RouteStageIdentity{Scope: scope, Platform: "opnsense", Stage: ActivateIngress, StepID: d, ProgramDigest: d},
		AttemptFence: 1, OperationID: "legacy", IssuedAt: at.Format(time.RFC3339Nano), ExpiresAt: at.Add(24 * time.Second).Format(time.RFC3339Nano)}
	proof, err := SignRouteStageReceipt(RouteStageReceipt{SchemaVersion: RouteStageReceiptVersion, Permit: permit, ObservedAt: at.Add(time.Second).Format(time.RFC3339Nano),
		ObservationDigest: d, JournalDigest: d}, key)
	if err != nil {
		t.Fatal(err)
	}
	return proof, key, NodeRecoverySigner{Scope: scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}, at
}

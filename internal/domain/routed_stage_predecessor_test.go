package domain

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestStagedReplacementRequiresExactSignedPredecessor(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	scope := NodeRecoveryScope{"tenant", "node", "namespace"}
	signer := NodeRecoverySigner{Scope: scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	digest := strings.Repeat("a", 64)
	at := time.Date(2026, 11, 26, 1, 0, 0, 0, time.UTC)
	old := RouteStageAssignment{Scope: scope, Platform: "linux", AuthorityID: "authority", Epoch: "epoch", AuthorityGeneration: 1,
		Fence: 1, Release: RouteStageRelease{"policy", "work-" + digest, 1, 1, digest, digest}, ProjectedArtifactDigest: digest}
	p := RouteStagePermit{SchemaVersion: RouteStagePermitVersion, Assignment: old,
		Target: RouteStageIdentity{scope, "linux", digest, ActivateIngress, digest}, AttemptFence: 2, OperationID: "first-activation",
		IssuedAt: at.Format(time.RFC3339Nano), ExpiresAt: at.Add(time.Minute).Format(time.RFC3339Nano)}
	proof, err := SignRouteStageReceipt(RouteStageReceipt{SchemaVersion: RouteStageReceiptVersion, Permit: p,
		ObservedAt: at.Add(time.Second).Format(time.RFC3339Nano), ObservationDigest: digest, JournalDigest: digest}, key)
	if err != nil {
		t.Fatal(err)
	}
	next := old
	next.Fence, next.ExpectedRevision, next.Release.Revision = 4, 1, 3
	next.Release.WorkID = "work-" + strings.Repeat("b", 64)
	next.PredecessorDigest, err = proof.Digest()
	if err != nil || next.VerifyPredecessor(proof, signer) != nil {
		t.Fatal("a new forward revision could not use its confirmed predecessor across abandoned attempts")
	}
	for _, name := range []string{"unbound", "wrong-digest", "namespace", "platform", "authority", "epoch", "generation", "resource", "same-fence", "wrong-revision", "old-target"} {
		t.Run(name, func(t *testing.T) {
			changed := next
			switch name {
			case "unbound":
				changed.PredecessorDigest = ""
			case "wrong-digest":
				changed.PredecessorDigest = digest
			case "namespace":
				changed.Scope.NamespaceID = "other"
			case "platform":
				changed.Platform = "opnsense"
			case "authority":
				changed.AuthorityID = "other"
			case "epoch":
				changed.Epoch = "other"
			case "generation":
				changed.AuthorityGeneration++
			case "resource":
				changed.Release.ResourceID = "other"
			case "same-fence":
				changed.Fence = old.Fence
			case "wrong-revision":
				changed.ExpectedRevision = 2
			case "old-target":
				changed.Release.Revision = 1
			}
			if changed.VerifyPredecessor(proof, signer) == nil {
				t.Fatal("a different predecessor authorized replacement")
			}
		})
	}
	forged := proof
	forged.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	next.PredecessorDigest, _ = forged.Digest()
	if next.VerifyPredecessor(forged, signer) == nil {
		t.Fatal("binding a forged receipt digest bypassed the node signature")
	}
	prepared := proof.Receipt
	prepared.Permit.Target.Stage = PrepareEgress
	nonActivation, err := SignRouteStageReceipt(prepared, key)
	if err != nil {
		t.Fatal(err)
	}
	next.PredecessorDigest, _ = nonActivation.Digest()
	if next.VerifyPredecessor(nonActivation, signer) == nil {
		t.Fatal("a signed preparation substituted for a confirmed activation")
	}
}

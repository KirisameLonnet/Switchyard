package domain

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestOPNsenseGuardChangesBindPlatformReceiptAndFence(t *testing.T) {
	at := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	digest := strings.Repeat("a", 64)
	scope := NodeRecoveryScope{"tenant", "pf", "namespace"}
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	permit := func(stage NativeStage, step string) RouteStagePermit {
		return RouteStagePermit{SchemaVersion: RouteStagePermitVersion,
			Assignment: RouteStageAssignment{Scope: scope, Platform: "opnsense", AuthorityID: "authority", Epoch: "epoch", AuthorityGeneration: 1, Fence: 1,
				Release: RouteStageRelease{"policy", "work-" + digest, 1, 1, digest, digest}, ProjectedArtifactDigest: digest},
			Target: RouteStageIdentity{scope, "opnsense", strings.Repeat(step, 64), stage, digest}, AttemptFence: 1, OperationID: string(stage),
			IssuedAt: at.Format(time.RFC3339Nano), ExpiresAt: at.Add(time.Minute).Format(time.RFC3339Nano)}
	}
	proof := func(p RouteStagePermit) SignedRouteStageReceipt {
		signed, err := SignRouteStageReceipt(RouteStageReceipt{SchemaVersion: RouteStageReceiptVersion, Permit: p,
			ObservedAt: at.Add(time.Second).Format(time.RFC3339Nano), ObservationDigest: digest, JournalDigest: digest}, key)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	held, active := proof(permit(ProtectIngress, "b")), proof(permit(ActivateIngress, "c"))
	receiptDigest, _ := active.Digest()
	change := RouteStageGuardChange{SchemaVersion: RouteStageGuardChangeVersion, Target: active.Receipt.Permit.Target, ReceiptDigest: receiptDigest, Fence: 1,
		Action: "protect", ConflictDigest: digest, IssuedAt: at.Format(time.RFC3339Nano), ExpiresAt: at.Add(45 * time.Second).Format(time.RFC3339Nano)}
	if !change.ValidAt(at) || !change.Matches(active) {
		t.Fatal("OPNsense exact activation guard permit was rejected")
	}
	for _, mutate := range []func(*RouteStageGuardChange){
		func(c *RouteStageGuardChange) { c.Target.Platform = "linux" },
		func(c *RouteStageGuardChange) { c.Target.Stage = ProtectIngress },
		func(c *RouteStageGuardChange) { c.Fence = 0 },
		func(c *RouteStageGuardChange) { c.ReceiptDigest = strings.Repeat("d", 64) },
		func(c *RouteStageGuardChange) { c.Action = "resume" },
		func(c *RouteStageGuardChange) { c.ExpiresAt = at.Add(61 * time.Second).Format(time.RFC3339Nano) },
	} {
		other := change
		mutate(&other)
		if other.ValidAt(at) && other.Matches(active) {
			t.Fatal("guard mutation authorized a different platform, receipt, stage or action")
		}
	}
	if change.ValidAt(at.Add(45 * time.Second)) {
		t.Fatal("expired guard change was admitted")
	}
	holdDigest, _ := held.Digest()
	pin := RouteStagePin{Identity: held.Receipt.Permit.Target, AssignmentFence: 1, AttemptFence: 1, ReceiptDigest: holdDigest, ReadyRevision: 8}
	sample := RouteStageGuardObservation{SchemaVersion: RouteStageGuardObservationVersion, Protection: pin.Identity, ProtectionDigest: pin.ReceiptDigest,
		Activation: change.Target, ActivationOperationID: active.Receipt.Permit.OperationID, ActivationDigest: receiptDigest,
		ForwardingDigest: digest, ClassificationDigest: digest, ObservedAt: at.Add(2 * time.Second).Format(time.RFC3339Nano)}
	if !sample.Matches(held, active, pin) {
		t.Fatal("local PF enforcement could not renew its original protection pin")
	}
	signed, err := SignRouteStageGuardObservation(sample, key)
	signer := NodeRecoverySigner{Scope: scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	if err != nil || signed.Verify(signer) != nil {
		t.Fatalf("PF guard signature failed: %v", err)
	}
	sample.Protection.Platform = "linux"
	if sample.Valid() {
		t.Fatal("protection and activation used different native guard profiles")
	}
}

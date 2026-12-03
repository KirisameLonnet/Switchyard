package domain

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestRouteStageReceiptsBindAssignmentAndAttempt(t *testing.T) {
	stamp := time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)
	digest := strings.Repeat("a", 64)
	local := NodeRecoveryScope{"tenant", "node", "namespace"}
	remote := NodeRecoveryScope{"tenant", "other", "scope"}
	permit := RouteStagePermit{
		SchemaVersion: RouteStagePermitVersion,
		Assignment: RouteStageAssignment{
			Scope: local, Platform: "opnsense", AuthorityID: "authority", Epoch: "epoch", AuthorityGeneration: 2,
			Fence: 8, Release: RouteStageRelease{"policy", "work-" + digest, 2, 1, digest, digest},
			ProjectedArtifactDigest: digest, ExpectedRevision: 1,
		},
		Target:       RouteStageIdentity{local, "opnsense", strings.Repeat("b", 64), PrepareReturn, digest},
		AttemptFence: 3, OperationID: "prepare-return-3",
		Prerequisites: []RouteStagePin{{RouteStageIdentity{remote, "linux", digest, PrepareReturn, digest}, 5, 7, digest, 311}},
		IssuedAt:      stamp.Format(time.RFC3339Nano), ExpiresAt: stamp.Add(time.Minute).Format(time.RFC3339Nano),
	}
	receipt := RouteStageReceipt{SchemaVersion: RouteStageReceiptVersion, Permit: permit,
		ObservedAt: stamp.Add(time.Second).Format(time.RFC3339Nano), ObservationDigest: digest, JournalDigest: digest}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer := NodeRecoverySigner{Scope: local, PublicKey: base64.RawURLEncoding.EncodeToString(public)}
	signed, err := SignRouteStageReceipt(receipt, private)
	if err != nil || signed.Verify(permit, signer) != nil {
		t.Fatalf("valid signed native step did not verify: %v", err)
	}
	for _, change := range []func(*RouteStagePermit){
		func(p *RouteStagePermit) { p.Assignment.AuthorityGeneration++ },
		func(p *RouteStagePermit) { p.Assignment.Fence++ },
		func(p *RouteStagePermit) { p.AttemptFence++ },
		func(p *RouteStagePermit) { p.Assignment.Release.InputGeneration++ },
		func(p *RouteStagePermit) { p.Target.Stage = ActivateIngress },
		func(p *RouteStagePermit) { p.Prerequisites[0].ReadyRevision++ },
		func(p *RouteStagePermit) { p.Prerequisites[0].AttemptFence++ },
		func(p *RouteStagePermit) { p.Prerequisites[0].Identity.Scope.NamespaceID = "different" },
	} {
		changed := permit
		changed.Prerequisites = slices.Clone(changed.Prerequisites)
		change(&changed)
		if signed.Verify(changed, signer) == nil {
			t.Fatalf("signed stage receipt authorized a different issued operation: %+v", changed)
		}
	}
	foreign := signer
	foreign.Scope = remote
	if signed.Verify(permit, foreign) == nil {
		t.Fatal("valid key for a different scope was allowed")
	}
	if permit.ValidAt(stamp.Add(-time.Nanosecond)) || permit.ValidAt(stamp.Add(time.Minute)) {
		t.Fatal("permit was accepted outside its active time")
	}
	late := receipt
	late.ObservedAt = permit.ExpiresAt
	if _, err := SignRouteStageReceipt(late, private); err == nil {
		t.Fatal("expired observation signed a stage completion")
	}
	permit.RecoveryFrom = digest
	if permit.Valid() {
		t.Fatal("receipt recovery was accepted for a preparation stage")
	}
	permit.Target.Stage = ActivateIngress
	receipt.Permit = permit
	recovered, err := SignRouteStageReceipt(receipt, private)
	if err != nil || recovered.Verify(permit, signer) != nil {
		t.Fatalf("valid read-only activation recovery did not verify: %v", err)
	}
	permit.RecoveryFrom = ""
	if recovered.Verify(permit, signer) == nil {
		t.Fatal("recovery receipt authorized ordinary activation")
	}
}

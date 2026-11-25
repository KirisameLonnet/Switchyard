package domain

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestOPNsenseReadinessBindsFreshnessAndOwner(t *testing.T) {
	scope := NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "router"}
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	signer := NodeRecoverySigner{Scope: scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	now := time.Date(2026, 11, 25, 15, 45, 1, 995000000, time.UTC)
	digest := strings.Repeat("a", 64)
	raw := OPNsenseReadiness{SchemaVersion: OPNsenseReadinessVersion, AuthorityID: "recovery",
		Permit:        OPNsensePlanPermit{NodeRecoveryScope: scope, OperationID: "apply", NodeFence: 1, TargetRevision: 1},
		ReceiptDigest: digest, RulesDigest: digest, ManagementDigest: digest, ObservedAt: now.Format(time.RFC3339Nano)}
	proof, err := SignOPNsenseReadiness(raw, key)
	if err != nil || proof.Verify("recovery", signer) != nil || !proof.Observation.FreshAt(now) {
		t.Fatalf("valid scoped readiness did not verify: %v", err)
	}
	if proof.Observation.FreshAt(now.Add(OPNsenseReadinessLifetime)) ||
		proof.Observation.FreshAt(now.Add(-2*time.Second-time.Nanosecond)) ||
		!proof.Observation.FreshAt(now.Add(OPNsenseReadinessLifetime-time.Nanosecond)) {
		t.Fatal("readiness freshness includes the expired boundary or has an unbounded future tolerance")
	}
	foreign := signer
	foreign.Scope.NamespaceID = "foreign"
	if proof.Verify("recovery", foreign) == nil || proof.Verify("old-recovery", signer) == nil {
		t.Fatal("readiness admitted the wrong authority or scope")
	}
	proof.Observation.ObservedAt = now.Add(time.Second).Format(time.RFC3339Nano)
	if proof.Verify("recovery", signer) == nil {
		t.Fatal("the timestamp changed without a new signature")
	}
}

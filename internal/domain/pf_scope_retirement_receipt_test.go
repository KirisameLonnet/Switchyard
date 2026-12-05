package domain

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestPFScopeRetirementSuccessorRejectsWrongWorkScopeAndSignatures(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	peer := NodeRecoveryScope{TenantID: "tenant", NodeID: "peer", NamespaceID: "root"}
	signer := NodeRecoverySigner{Scope: peer, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	digest := strings.Repeat("a", 64)
	t0 := time.Unix(1000, 0).UTC()
	assignment := RouteStageAssignment{Scope: peer, Platform: "openwrt", AuthorityID: "authority", Epoch: "epoch",
		AuthorityGeneration: 1, Fence: 1, Release: RouteStageRelease{"mesh", "work-" + digest, 1, 1, digest, digest}, ProjectedArtifactDigest: digest}
	permit := RouteStagePermit{SchemaVersion: RouteStagePermitVersion, Assignment: assignment, AttemptFence: 1, OperationID: "activate-old",
		Target:   RouteStageIdentity{peer, "openwrt", digest, ActivateIngress, digest},
		IssuedAt: t0.Format(time.RFC3339Nano), ExpiresAt: t0.Add(time.Minute).Format(time.RFC3339Nano)}
	old, err := SignRouteStageReceipt(RouteStageReceipt{SchemaVersion: RouteStageReceiptVersion, Permit: permit,
		ObservedAt: t0.Add(time.Second).Format(time.RFC3339Nano), ObservationDigest: digest, JournalDigest: digest}, key)
	if err != nil {
		t.Fatal(err)
	}
	active, err := old.Digest()
	if err != nil {
		t.Fatal(err)
	}
	const workID = "sealed-retirement-work"
	sign := func(phase PFScopeRetirementPeerPhase, protection, program string, at time.Time) SignedPFScopeRetirementPeerReadback {
		t.Helper()
		perm := NewPFScopeRetirementPeerPermit(workID, permit, phase, active, protection, program, at)
		r, err := SignPFScopeRetirementPeerReadback(PFScopeRetirementPeerReadback{Permit: perm, ObservedAt: at.Add(time.Second).Format(time.RFC3339Nano),
			DefinitionsDigest: program, ForwardDigest: program, ClassifierDigest: program, ForwardJumpDigest: program, ClassifierJumpDigest: program}, key)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	retired := NodeRecoveryScope{TenantID: peer.TenantID, NodeID: "old-pf", NamespaceID: "root"}
	proof := PFScopeRetirementSuccessor{WorkID: workID, Retired: retired,
		Peer: PFScopeRetirementPeer{Scope: peer, Activation: &old, ProtectionDigest: digest, WithdrawalDigest: strings.Repeat("b", 64)}}
	proof.Protection = sign(PFScopeRetirementProtect, "", digest, t0.Add(time.Minute))
	raw, err := json.Marshal(proof.Protection)
	if err != nil {
		t.Fatal(err)
	}
	sha := sha256.Sum256(raw)
	proof.Withdrawal = sign(PFScopeRetirementWithdraw, hex.EncodeToString(sha[:]), proof.Peer.WithdrawalDigest, t0.Add(2*time.Minute))
	if proof.Verify(workID, peer, old, signer) != nil {
		t.Fatal("complete exact successor proof was rejected")
	}
	otherScope := peer
	otherScope.NamespaceID = "another-scope"
	if proof.Verify("another-work", peer, old, signer) == nil || proof.Verify(workID, otherScope, old, signer) == nil {
		t.Fatal("proof accepted under another scope or work")
	}
	for _, mutate := range []func(*PFScopeRetirementSuccessor){
		func(p *PFScopeRetirementSuccessor) { p.Protection = SignedPFScopeRetirementPeerReadback{} },
		func(p *PFScopeRetirementSuccessor) { p.Withdrawal = SignedPFScopeRetirementPeerReadback{} },
		func(p *PFScopeRetirementSuccessor) { p.Withdrawal.Signature = p.Protection.Signature },
	} {
		wrong := proof
		mutate(&wrong)
		if wrong.Verify(workID, peer, old, signer) == nil {
			t.Fatal("accepted incomplete or forged proof")
		}
	}
}

func TestPFScopeRetirementPeerReadbackBindsProtectBeforeWithdraw(t *testing.T) {
	const work = "pf-retirement-fixture"
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	peer := NodeRecoveryScope{TenantID: "tenant", NodeID: "peer", NamespaceID: "root"}
	signer := NodeRecoverySigner{Scope: peer, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	activated := RouteStagePermit{Target: RouteStageIdentity{Scope: peer}, Assignment: RouteStageAssignment{
		AuthorityID: "authority", Epoch: "epoch", AuthorityGeneration: 1, Fence: 4,
	}}
	now := time.Unix(1000, 0).UTC()
	activeDigest, program := strings.Repeat("a", 64), strings.Repeat("b", 64)
	permit := NewPFScopeRetirementPeerPermit(work, activated, PFScopeRetirementProtect, activeDigest, "", program, now)
	readback := PFScopeRetirementPeerReadback{Permit: permit, ObservedAt: now.Add(time.Second).Format(time.RFC3339Nano),
		DefinitionsDigest: program, ForwardDigest: program, ClassifierDigest: program, ForwardJumpDigest: program, ClassifierJumpDigest: program}
	signed, err := SignPFScopeRetirementPeerReadback(readback, key)
	if err != nil || signed.Verify(permit, signer) != nil {
		t.Fatalf("signed protection readback: %v", err)
	}
	noProtection := NewPFScopeRetirementPeerPermit(work, activated, PFScopeRetirementWithdraw, activeDigest, "", program, now)
	if noProtection.ValidAt(now) {
		t.Fatal("withdrawal without an exact protection digest admitted")
	}
	withdraw := NewPFScopeRetirementPeerPermit(work, activated, PFScopeRetirementWithdraw, activeDigest, strings.Repeat("c", 64), program, now)
	if !withdraw.ValidAt(now) || signed.Verify(withdraw, signer) == nil {
		t.Fatal("protection readback was accepted as withdrawal")
	}
	for _, mutate := range []func(*PFScopeRetirementPeerReadback){
		func(r *PFScopeRetirementPeerReadback) { r.Permit.WorkID = "another-work" },
		func(r *PFScopeRetirementPeerReadback) { r.Permit.PeerFence++ },
		func(r *PFScopeRetirementPeerReadback) { r.Permit.Generation++ },
		func(r *PFScopeRetirementPeerReadback) { r.DefinitionsDigest = activeDigest },
		func(r *PFScopeRetirementPeerReadback) { r.ObservedAt = permit.ExpiresAt },
	} {
		altered := signed
		mutate(&altered.Readback)
		if altered.Verify(permit, signer) == nil {
			t.Fatal("altered scope, receipt or timing admitted")
		}
	}
}

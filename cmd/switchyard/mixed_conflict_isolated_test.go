//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/domain"
)

// The signer is a control-plane fixture. Native reporting and actual PF
// traffic are exercised by the separate disposable OPNsense guest.
func verifyMixedOPNsenseConflict(t *testing.T, ctx context.Context,
	operator, node blockAuthorityConfig, linux domain.RoutedPlanPermit, installed domain.SignedOPNsenseInstallation,
	key ed25519.PrivateKey, recordReady func(domain.SignedOPNsenseReadiness, string),
	newReady func() domain.SignedOPNsenseReadiness, claim func(bool), checkWork func(v1.RoutedInstallationPhase),
	browserStage func(string),
) {
	t.Helper()
	store, closeStore, err := openFencedStore(ctx, operator.Intent, operator.Recovery)
	if err != nil {
		t.Fatal(err)
	}
	defer closeStore()
	authority, reader, closeReader, err := openActiveNodeAuthority(ctx, node)
	if err != nil {
		t.Fatal(err)
	}
	defer closeReader()
	feed, err := etcd.NewRoutedNodeFeed(authority, reader, node.Intent.Root, linux.RecoveryScope(), linux.Leases)
	if err != nil {
		t.Fatal(err)
	}
	hold := func(want string) {
		t.Helper()
		proof, err := feed.ReadDependencyConflict(ctx, linux)
		if err != nil || proof != want {
			t.Fatalf("unexpected mixed hold proof %q, wanted %q: %v", proof, want, err)
		}
	}
	hold("")
	old := newReady()
	recordReady(old, "")
	p := installed.Installation.Permit
	o := domain.OPNsenseConflict{SchemaVersion: domain.OPNsenseConflictVersion, AuthorityID: installed.Installation.AuthorityID,
		Permit: p, ReceiptDigest: serveTestDigest([]byte(testJSON(t, installed))), NativeDigest: serveTestDigest([]byte("observed scoped gateway drift")),
		Reason: domain.OPNsenseConflictGateway, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	wrong := o
	wrong.ReceiptDigest = serveTestDigest([]byte("different installation"))
	sign := func(value domain.OPNsenseConflict) domain.SignedOPNsenseConflict {
		t.Helper()
		proof, err := domain.SignOPNsenseConflict(value, key)
		if err != nil {
			t.Fatal(err)
		}
		return proof
	}
	if err := store.RecordOPNsenseConflict(ctx, sign(wrong)); !errors.Is(err, domain.ErrOPNsenseConflict) {
		t.Fatalf("a signed conflict for a different receipt was admitted: %v", err)
	}
	claim(true)
	proof := sign(o)
	digest := serveTestDigest([]byte(testJSON(t, proof)))
	if err := store.RecordOPNsenseConflict(ctx, proof); err != nil {
		t.Fatal(err)
	}
	claim(false)
	hold(digest)
	checkWork(v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFLICTED)
	browserStage("conflicted")
	recordReady(old, domain.ErrOPNsenseReadiness.Error())
	hold(digest)
	recordReady(newReady(), "")
	hold("")
	claim(true)
	if err := store.RecordOPNsenseConflict(ctx, proof); err != nil {
		t.Fatal(err)
	}
	hold("")
	checkWork(v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED)
	browserStage("recovered")

	// The same native change can recur after a separate observer proves recovery.
	o.ObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
	repeated := sign(o)
	if err := store.RecordOPNsenseConflict(ctx, repeated); err != nil {
		t.Fatal(err)
	}
	claim(false)
	hold(serveTestDigest([]byte(testJSON(t, repeated))))
	checkWork(v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFLICTED)
	recordReady(newReady(), "")
	hold("")
	checkWork(v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED)
	t.Log("the official mixed claim gate and exact Linux dependency reader stopped on a signed PF conflict, refused stale readiness and ignored exact conflict history replay after fresh recovery")
}

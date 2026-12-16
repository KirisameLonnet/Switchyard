//go:build linux

package agent

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"switchyard/internal/domain"
)

// Two sites each sign with their own authority key. The node trusts both,
// refuses any other key, and is the serialization point: of two directives at
// the same version it applies exactly one, and the other is reported stale with
// the version the node holds.
func TestEgressSwitchDirectiveTrustSetAndNodeSideSerialization(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	engine := newSwitchEngine(t, &fakeDataplane{})
	group := switchProgram().Selectors[0].ID
	groups := map[string]bool{group: true}
	siteA := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{11}, ed25519.SeedSize))
	siteB := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{12}, ed25519.SeedSize))
	stranger := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{13}, ed25519.SeedSize))
	signer := func(key ed25519.PrivateKey) domain.NodeRecoverySigner {
		return domain.NodeRecoverySigner{Scope: engine.Scope(),
			PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	}
	trust := []domain.NodeRecoverySigner{signer(siteA), signer(siteB)}
	issue := func(key ed25519.PrivateKey, operation string, version uint64) domain.SignedEgressSwitchGroupDirective {
		t.Helper()
		signed, err := domain.SignEgressSwitchGroupDirective(domain.EgressSwitchGroupDirective{
			SchemaVersion: domain.EgressSwitchDirectiveVersion, TenantID: "tenant", NodeID: "node", NamespaceID: "root",
			PlanHash: switchPlan, GroupID: group, Directive: domain.DefaultEgressSwitchDirective(), Clear: true,
			OperationID: operation, Version: version, IssuedAt: now.Add(-time.Minute).Format(time.RFC3339),
			ExpiresAt: now.Add(time.Minute).Format(time.RFC3339)}, key)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	apply := func(d domain.SignedEgressSwitchGroupDirective) error {
		_, err := engine.ApplyEgressSwitchDirectiveTrusted(t.Context(), switchPlan, d, trust, now, groups)
		return err
	}

	if err := apply(issue(stranger, "op-x", 1)); !errors.Is(err, ErrEgressSwitchDirective) {
		t.Fatalf("a directive signed by an unknown key was accepted: %v", err)
	}
	if loaded, _ := engine.LoadEgressSwitchDirectives(switchPlan); len(loaded) != 0 {
		t.Fatalf("an untrusted directive was persisted: %+v", loaded)
	}
	// Both sites' keys are trusted.
	if err := apply(issue(siteA, "op-a1", 1)); err != nil {
		t.Fatalf("site A directive refused: %v", err)
	}
	if err := apply(issue(siteB, "op-b2", 2)); err != nil {
		t.Fatalf("site B directive refused: %v", err)
	}
	// Both sites issue version 3 concurrently: only the first is applied.
	if err := apply(issue(siteA, "op-a3", 3)); err != nil {
		t.Fatalf("first version 3 refused: %v", err)
	}
	err := apply(issue(siteB, "op-b3", 3))
	var stale *EgressSwitchStaleError
	if !errors.As(err, &stale) || stale.Accepted != 3 || !errors.Is(err, ErrEgressSwitchDirective) {
		t.Fatalf("the second version 3 was not reported stale at 3: %v", err)
	}
	// A lower version from either site is stale too and never undoes the newer one.
	if err := apply(issue(siteB, "op-b1", 1)); !errors.As(err, &stale) || stale.Accepted != 3 {
		t.Fatalf("an older version was not reported stale: %v", err)
	}
	loaded, err := engine.LoadEgressSwitchDirectives(switchPlan)
	if err != nil || loaded[group].OperationID != "op-a3" || loaded[group].Version != 3 {
		t.Fatalf("the accepted directive changed: %+v %v", loaded[group], err)
	}
	// Renumbering past the node's version succeeds, from either key.
	if err := apply(issue(siteB, "op-b3", 4)); err != nil {
		t.Fatalf("the renumbered directive was refused: %v", err)
	}
	// A directive that is only stale-by-version still needs a trusted key.
	if err := apply(issue(stranger, "op-x", 5)); !errors.Is(err, ErrEgressSwitchDirective) || errors.As(err, &stale) {
		t.Fatalf("an unknown key was not refused outright: %v", err)
	}
}

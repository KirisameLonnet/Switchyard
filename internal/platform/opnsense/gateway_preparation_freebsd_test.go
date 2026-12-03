//go:build freebsd

package opnsense

import (
	"bytes"
	"errors"
	"os"
	"testing"

	"switchyard/internal/domain"
)

func TestNativeGatewayPreparation(t *testing.T) {
	first, second := os.Getenv("SWITCHYARD_NATIVE_FIRST_RULE"), os.Getenv("SWITCHYARD_NATIVE_SECOND_RULE")
	if first == "" || second == "" {
		t.Skip("requires the isolated OPNsense scoped-batch guest fixture")
	}
	ctx := t.Context()
	var rules []domain.OPNsenseRuleEvidence
	for _, lease := range []domain.OPNsenseRuleLease{{UUID: first, Lease: "guest-lease"}, {UUID: second, Lease: "second-lease"}} {
		proof, err := ObserveScopedRule(ctx, lease.UUID, lease.Lease, "SWY_B")
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, proof)
	}
	config, err := os.ReadFile("/conf/config.xml")
	if err != nil {
		t.Fatal(err)
	}
	before, err := readGeneratedRules()
	if err != nil {
		t.Fatal(err)
	}
	active, err := observeActiveRuleSet(ctx)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := PrepareGatewayBatch(ctx, rules)
	if err != nil || prepared.ActiveRulesDigest != rules[0].PFRulesDigest || prepared.OriginalDigest != hashObservation(string(before)) ||
		prepared.CandidateDigest == prepared.OriginalDigest {
		t.Fatalf("expected a validated native candidate for two gateways, got %+v, %v", prepared, err)
	}
	if _, err := PrepareGatewayBatch(ctx, []domain.OPNsenseRuleEvidence{rules[0], rules[0]}); !errors.Is(err, ErrScopedRule) {
		t.Fatalf("duplicate native rule was not rejected: %v", err)
	}
	stale := append([]domain.OPNsenseRuleEvidence(nil), rules...)
	stale[1].Rule.TargetGateway.NextHop = stale[1].Rule.CurrentGateway.NextHop
	if _, err := PrepareGatewayBatch(ctx, stale); !errors.Is(err, ErrGatewayPreparation) {
		t.Fatalf("mismatched gateway was not rejected by the native model: %v", err)
	}
	path := "/tmp/rules.debug"
	t.Cleanup(func() {
		if err := os.WriteFile(path, before, 0600); err != nil {
			t.Error(err)
		}
	})
	broken := append(bytes.Clone(before), []byte("\nthis is invalid PF syntax\n")...)
	if err := os.WriteFile(path, broken, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareGatewayBatch(ctx, rules); !errors.Is(err, ErrGatewayPreparation) {
		t.Fatalf("invalid candidate syntax was accepted: %v", err)
	}
	checkActive, err := observeActiveRuleSet(ctx)
	if err != nil || !checkActive.sameRules(active) {
		t.Fatal("active rules changed during gateway preflight")
	}
	checkConfig, err := os.ReadFile("/conf/config.xml")
	if err != nil || !bytes.Equal(checkConfig, config) {
		t.Fatal("native model changed during gateway preflight")
	}
}

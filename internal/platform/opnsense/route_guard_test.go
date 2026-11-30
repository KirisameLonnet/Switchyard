package opnsense

import (
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestDisabledPassRequiresActualDenyWithoutOverlappingPass(t *testing.T) {
	rule := testManagedPFRule("8eb12c60-139b-48df-a9eb-234315f1e89f")
	b := ingressBoundary{device: rule.Device, source: rule.Source, groups: map[string]bool{"epair": true}, allows: []domain.OPNsenseFilterRule{rule}}
	const deny = `block drop in quick on epair0a inet from 192.0.2.42 to any label "acdbb900b50d8fb4ae21ddfdc609ecf8"`
	const broad = `pass in quick on epair0a inet from 192.0.2.0/24 to any flags S/SA keep state`
	for _, tc := range []struct {
		rules string
		want  bool
	}{
		{deny, true}, {"pass out all flags S/SA keep state\n" + deny, true},
		{broad + "\n" + deny, false}, {broad, false},
		{`anchor "foreign" in on epair0a all` + "\n" + deny, false},
		{strings.Replace(deny, "192.0.2.42", "192.0.2.43", 1), false},
	} {
		if b.protectedOrder(tc.rules) != tc.want {
			t.Fatalf("unexpected disabled-pass boundary: %s", tc.rules)
		}
	}
}

func TestGuardComparisonRetainsAllIndependentPFBytes(t *testing.T) {
	rule := testManagedPFRule("8eb12c60-139b-48df-a9eb-234315f1e89f")
	proof := domain.OPNsenseRuleEvidence{SchemaVersion: domain.OPNsenseRuleEvidenceSchema, SystemVersion: domain.OPNsenseScopedRuleVersion,
		Rule: rule, PFRulePosition: 1, PFRuleDigest: strings.Repeat("c", 64), PFRulesDigest: strings.Repeat("d", 64)}
	const pass = `pass in quick on epair0a route-to (epair2a 198.51.101.15) inet proto tcp from 192.0.2.42 to 203.0.113.70 port = 43202 flags S/SA keep state label "8eb12c60-139b-48df-a9eb-234315f1e89f"`
	const independent = "block drop all\npass out all flags S/SA keep state\n"
	owned := []domain.OPNsenseRuleEvidence{proof}
	before, ok := routeGuardUnmanaged(pass+"\n"+independent, owned, false)
	after, afterOK := routeGuardUnmanaged(independent, owned, true)
	if !ok || !afterOK || before != after {
		t.Fatal("disabling the exact pass changed the independent digest")
	}
	for _, input := range []string{pass + "\n" + independent, pass + "\n" + pass + "\n" + independent} {
		if _, ok := routeGuardUnmanaged(input, owned, true); ok {
			t.Fatal("protected readback accepted an owned active label")
		}
	}
	if _, ok := routeGuardUnmanaged(independent, owned, false); ok {
		t.Fatal("active readback accepted a missing pass")
	}
	changed, _ := routeGuardUnmanaged(strings.Replace(independent, "drop", "return", 1), owned, true)
	if changed == before {
		t.Fatal("an independent edit disappeared from the compare fence")
	}
}

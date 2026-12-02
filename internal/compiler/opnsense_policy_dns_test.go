package compiler

import (
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestOPNsenseDNSPolicyKeepsOrderedAliasesWithinTheStaticScope(t *testing.T) {
	model, _ := opnsensePolicyFixture()
	model.Sources = model.Sources[:1]
	first := domain.DNSGroupVersion{TenantID: "tenant", LibraryID: "library", GroupID: "first", Revision: 1, Digest: strings.Repeat("a", 64)}
	second := first
	second.GroupID = "second"
	resolver := domain.DNSResolverScope{Node: domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "root"},
		IngressPointID: "lan", ResolverID: "dns", Generation: 1}
	analysis := domain.IntentAnalysis{Resolved: domain.ResolvedPolicy{TenantID: "tenant", Policy: domain.Policy{
		Default: &domain.Action{Kind: domain.ActionBlock},
		Rules: []domain.Rule{
			{ID: "second", Order: 20, Match: domain.Match{Destinations: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}},
				Action: domain.Action{Kind: domain.ActionRoute, Egress: "proxy"}},
			{ID: "first", Order: 10, Match: domain.Match{Destinations: []netip.Prefix{
				netip.MustParsePrefix("203.0.113.0/25"), netip.MustParsePrefix("198.51.100.0/24")}},
				Action: domain.Action{Kind: domain.ActionRoute, Egress: "direct"}},
		},
	}}, DNSConditions: []domain.DNSRuleCondition{{RuleID: "first", Groups: []domain.DNSGroupVersion{first}},
		{RuleID: "second", Groups: []domain.DNSGroupVersion{second}}}}
	program, err := CompileOPNsenseDNSPolicyProgram(analysis, model, resolver, "vtnet2")
	if err != nil {
		t.Fatal(err)
	}
	rows := OPNsensePolicyRows(program)
	if len(rows) != 5 {
		t.Fatalf("expected two guarded aliases and one scoped fallback: %v", rows)
	}
	a, _ := OPNsenseDNSAliasIdentity(resolver, first)
	b, _ := OPNsenseDNSAliasIdentity(resolver, second)
	for i, expected := range []struct{ alias, prefix, gateway string }{
		{a, "203.0.113.0/25", "WAN"}, {b, "203.0.113.0/24", "PROXY"},
	} {
		guard, route := rows[2*i], rows[2*i+1]
		if guard["quick"] != "0" || guard["action"] != "block" || guard["destination_net"] != expected.prefix ||
			guard["tag"] == "" || route["tagged"] != guard["tag"] || route["uuid"] == guard["uuid"] ||
			route["destination_net"] != expected.alias || route["action"] != "pass" || route["quick"] != "1" || route["gateway"] != expected.gateway ||
			guard["source_net"] != route["source_net"] || guard["interface"] != route["interface"] {
			t.Fatalf("rule lost its ordered static intersection: guard=%v route=%v", guard, route)
		}
	}
	if rows[0]["tag"] == rows[2]["tag"] || rows[4]["quick"] != "1" || rows[4]["action"] != "block" ||
		strings.Contains(rows[4]["destination_net"], "198.51.100") {
		t.Fatalf("DNS miss leaked or the native scope captured an excluded address: %v", rows)
	}
	if rendered := string(RenderOPNsensePolicy(program)); !strings.Contains(rendered, "to <"+a+">") ||
		!strings.Contains(rendered, "tagged "+rows[0]["tag"]) {
		t.Fatalf("raw PF and automation projections disagree: %s", rendered)
	}
	if _, err := CompileOPNsenseDNSPolicyProgram(analysis, model, resolver, "wg1"); err == nil {
		t.Fatal("accepted a DNS resolver on a different device")
	}
}

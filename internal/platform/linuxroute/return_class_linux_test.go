//go:build linux

package linuxroute

import (
	"net/netip"
	"testing"

	"switchyard/internal/inventory"
)

func TestReplyClassPreservesIndependentNativeSourceRule(t *testing.T) {
	priority, table := uint32(96), uint32(204)
	rules := []inventory.LinuxRuleObservation{{Family: "ipv4", Priority: &priority, Selector: "address", SourcePrefix: netip.MustParsePrefix("10.64.10.15/32"), Action: "lookup", Table: &table}}
	parse := netip.MustParseAddr
	known, ok := returnRulesForClass(rules, "ipv4", parse("203.0.113.10"), parse("203.0.113.10"), parse("10.64.10.11"), parse("10.64.10.11"))
	if !ok || len(known) != 0 {
		t.Fatal("an independent native source rule rejected an unrelated reply")
	}
	if _, ok := returnRulesForClass(rules, "ipv4", parse("10.64.10.1"), parse("10.64.10.20"), parse("10.64.10.11"), parse("10.64.10.11")); ok {
		t.Fatal("partially overlapping native source route was ignored")
	}
	known, ok = returnRulesForClass(rules, "ipv4", parse("10.64.10.15"), parse("10.64.10.15"), parse("10.64.10.11"), parse("10.64.10.11"))
	if !ok || len(known) != 1 || known[0].Selector != "any" || *known[0].Table != 204 {
		t.Fatal("a matching native source route was removed from the reply proof")
	}
}

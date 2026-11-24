package compiler

import (
	"fmt"
	"net/netip"
	"reflect"
	"testing"

	"switchyard/internal/domain"
)

func TestPolicyImpactComparesActiveOrderAndFallbacks(t *testing.T) {
	block := domain.Action{Kind: domain.ActionBlock}
	route := domain.Action{Kind: domain.ActionRoute, Egress: "primary", Alternatives: []string{"east", "west"}}
	routeSwapped := domain.Action{Kind: domain.ActionRoute, Egress: "primary", Alternatives: []string{"west", "east"}}
	matching := domain.Match{
		Sources:          []netip.Prefix{netip.MustParsePrefix("2001:db8:10::/64")},
		Destinations:     []netip.Prefix{netip.MustParsePrefix("2001:db8:20::/64")},
		Protocols:        []uint8{6},
		DestinationPorts: []domain.PortRange{{First: 443, Last: 443}},
	}
	allow := domain.Rule{ID: "route-web", Order: 10, Match: matching, Action: route}
	cover := domain.Rule{ID: "cover", Order: 20, Match: matching, Action: block}
	before := domain.Policy{Default: &block, Rules: []domain.Rule{allow, cover}}
	changed := allow
	changed.Action = routeSwapped
	after := domain.Policy{Default: &block, Rules: []domain.Rule{cover, changed}}
	impact, err := ComparePolicyImpact(before, after)
	if err != nil || impact.Status != PolicyImpactComplete || impact.Changed != 1 || impact.FirstChange == nil {
		t.Fatalf("fallback order change was not found: %+v, %v", impact, err)
	}
	flow := impact.FirstChange.Flow
	if flow.Source.String() != "2001:db8:10::" || flow.Destination.String() != "2001:db8:20::" ||
		flow.Protocol == nil || *flow.Protocol != 6 || flow.DestinationPort == nil || *flow.DestinationPort != 443 {
		t.Fatalf("unexpected witness: %+v", flow)
	}
	availability := map[string]bool{"primary": false, "east": true, "west": true}
	original, err := EvaluatePolicy(before, flow, availability)
	next, errNext := EvaluatePolicy(after, flow, availability)
	if err != nil || errNext != nil || original.Egress != "east" || next.Egress != "west" {
		t.Fatalf("witness does not reproduce different choices: %+v %v, %+v %v", original, err, next, errNext)
	}
	reordered := cover
	reordered.Order = 5
	after.Rules[0] = reordered
	impact, err = ComparePolicyImpact(before, after)
	if err != nil || impact.Status != PolicyImpactComplete || impact.Changed != 1 || impact.FirstChange.Candidate.RuleID != cover.ID ||
		impact.FirstChange.Candidate.Action.Kind != domain.ActionBlock {
		t.Fatalf("rule priority change was not found: %+v, %v", impact, err)
	}
	// Results are deterministic and retain a detached action from the input.
	stable, err := ComparePolicyImpact(before, after)
	if err != nil || !reflect.DeepEqual(impact, stable) {
		t.Fatalf("unstable repeated comparison: %+v, %v", stable, err)
	}
	allow.Action.Alternatives[0] = "changed-after-computation"
	if impact.FirstChange.Baseline.Action.Alternatives[0] != "east" {
		t.Fatal("witness still aliases the caller's alternatives")
	}
}

func TestPolicyImpactUnionsNegationsAndUnknowns(t *testing.T) {
	block := domain.Action{Kind: domain.ActionBlock}
	route := domain.Action{Kind: domain.ActionRoute, Egress: "wan"}
	before := domain.Policy{Default: &block, Rules: []domain.Rule{
		{ID: "original", Order: 1, Action: route, Match: domain.Match{
			Destinations:       []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("::/0")},
			NegateDestinations: true,
			Protocols:          []uint8{6, 17},
			DestinationPorts:   []domain.PortRange{{First: 0, Last: 65535}},
		}},
	}}
	after := domain.Policy{Default: &block, Rules: append([]domain.Rule(nil), before.Rules...)}
	after.Rules[0].ID = "replacement"
	after.Rules[0].Match.Destinations = []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/25"), netip.MustParsePrefix("192.0.2.128/25"),
		netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1"),
	}
	impact, err := ComparePolicyImpact(before, after)
	if err != nil || impact.Status != PolicyImpactComplete || impact.Changed != 0 || impact.Indeterminate != 0 {
		t.Fatalf("equivalent ranges and changed rule identity reported a behavior change: %+v, %v", impact, err)
	}
	after.Rules[0].Match.Protocols = nil
	impact, err = ComparePolicyImpact(before, after)
	if err != nil || impact.Status != PolicyImpactIndeterminate || impact.Indeterminate == 0 ||
		impact.FirstIndeterminate == nil || impact.FirstIndeterminate.Candidate.RuleID != "replacement" ||
		impact.FirstIndeterminate.Candidate.Action != nil {
		t.Fatalf("ambiguous non-transport port match was treated as determinate: %+v, %v", impact, err)
	}
}

func TestPolicyImpactDoesNotReturnPartialResultAtWorkLimit(t *testing.T) {
	block := domain.Action{Kind: domain.ActionBlock}
	route := domain.Action{Kind: domain.ActionRoute, Egress: "wan"}
	policy := domain.Policy{Default: &block}
	for i := range 150 {
		policy.Rules = append(policy.Rules, domain.Rule{ID: fmt.Sprintf("rule-%d", i), Order: int64(i), Action: route,
			Match: domain.Match{Sources: []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), 32)},
				Destinations: []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}), 32)}}})
	}
	impact, err := ComparePolicyImpact(domain.Policy{Default: &block}, policy)
	if err != nil || impact != (PolicyImpact{Status: PolicyImpactLimit}) {
		t.Fatalf("over-budget partition returned apparently verified results: %+v, %v", impact, err)
	}
}

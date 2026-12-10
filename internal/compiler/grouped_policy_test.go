package compiler

import (
	"fmt"
	"math/rand"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func groupedFixture() (domain.GroupedPolicy, []domain.AddressGroup) {
	lib := []domain.AddressGroup{
		{TenantID: "a", ID: "source", Members: []domain.AddressGroupMember{
			addressLeaf("direct", "192.0.2.20/24"), addressLink("nested", "a", "child"),
		}},
		{TenantID: "a", ID: "child", Members: []domain.AddressGroupMember{
			addressLeaf("duplicate", "192.0.2.0/24"), addressLeaf("other", "203.0.113.0/24"),
		}},
		{TenantID: "a", ID: "destination", Members: []domain.AddressGroupMember{addressLeaf("dst", "198.51.100.0/24")}},
		{TenantID: "b", ID: "source", Members: []domain.AddressGroupMember{addressLeaf("other-tenant", "10.0.0.0/8")}},
	}
	in := domain.GroupedPolicy{TenantID: "a", Default: ref(route("default")), Rules: []domain.GroupedPolicyRule{
		{Rule: domain.Rule{ID: "later", Order: 20, Action: route("later")}},
		{Rule: domain.Rule{ID: "first", Order: 10, Match: domain.Match{
			Sources:   []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.0.2.1/24")},
			Protocols: []uint8{6}, DestinationPorts: []domain.PortRange{{First: 443, Last: 443}},
		}, Action: route("main", "backup")}, SourceGroups: []domain.AddressGroupRef{addressRef("a", "source")}, DestinationGroups: []domain.AddressGroupRef{addressRef("a", "destination")}},
	}}
	return in, lib
}

func TestResolveGroupedPolicyFeedsEvaluatorAndPreservesSources(t *testing.T) {
	in, lib := groupedFixture()
	got, err := ResolveGroupedPolicy(in, lib)
	if err != nil {
		t.Fatal(err)
	}
	if got.TenantID != "a" || len(got.Policy.Rules) != 2 || got.Policy.Rules[0].ID != "first" || got.Policy.Rules[1].ID != "later" {
		t.Fatalf("wrong tenant or ordering: %#v", got)
	}
	first := got.Policy.Rules[0]
	if !reflect.DeepEqual(first.Match.Sources, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("203.0.113.0/24")}) {
		t.Fatalf("sources not merged canonically: %#v", first.Match.Sources)
	}
	if !reflect.DeepEqual(first.Action.Alternatives, []string{"backup"}) || first.Order != 10 {
		t.Fatalf("rule order or alternatives changed: %#v", first)
	}
	provenance := got.AddressSources[0]
	if provenance.RuleID != "first" || provenance.Order != 10 || len(provenance.Sources) != 2 || !provenance.Sources[0].Direct || len(provenance.Sources[0].GroupSources) != 2 || len(provenance.Destinations) != 1 {
		t.Fatalf("missing direct or grouped provenance: %#v", provenance)
	}
	if !reflect.DeepEqual(provenance.Sources[0].DirectPrefixes, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.0.2.1/24")}) {
		t.Fatalf("direct source prefixes were not preserved: %#v", provenance.Sources[0])
	}
	for _, source := range provenance.Sources[0].GroupSources {
		if source.TenantID != "a" || len(source.Path) == 0 || source.Path[0].GroupID != "source" {
			t.Fatalf("incorrect source path: %#v", source)
		}
	}
	decision, err := EvaluatePolicy(got.Policy, baseFlow(), map[string]bool{"main": false, "backup": true, "later": true, "default": true})
	if err != nil || decision.RuleID != "first" || decision.Egress != "backup" {
		t.Fatalf("resolved policy did not retain matching and fallback: %#v, %v", decision, err)
	}
	flow := baseFlow()
	flow.Destination = netip.MustParseAddr("203.0.113.10")
	decision, err = EvaluatePolicy(got.Policy, flow, map[string]bool{"later": true})
	if err != nil || decision.RuleID != "later" {
		t.Fatalf("destination AND condition not preserved: %#v, %v", decision, err)
	}
}

func TestResolveGroupedPolicyDeterminismAndIsolation(t *testing.T) {
	in, lib := groupedFixture()
	want, err := ResolveGroupedPolicy(in, lib)
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(4))
	for i := 0; i < 30; i++ {
		input, library := groupedFixture()
		rng.Shuffle(len(input.Rules), func(i, j int) { input.Rules[i], input.Rules[j] = input.Rules[j], input.Rules[i] })
		for j := range input.Rules {
			prefixes := input.Rules[j].Rule.Match.Sources
			rng.Shuffle(len(prefixes), func(i, j int) { prefixes[i], prefixes[j] = prefixes[j], prefixes[i] })
		}
		rng.Shuffle(len(library), func(i, j int) { library[i], library[j] = library[j], library[i] })
		for j := range library {
			members := library[j].Members
			rng.Shuffle(len(members), func(i, j int) { members[i], members[j] = members[j], members[i] })
		}
		got, err := ResolveGroupedPolicy(input, library)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("order affected resolution: %#v, %v", got, err)
		}
	}
	// Mutating inputs after return cannot alter the resolved value.
	in.Default.Egress = "mutated"
	in.Rules[1].Rule.Match.Protocols[0] = 17
	in.Rules[1].Rule.Match.DestinationPorts[0].First = 1
	in.Rules[1].Rule.Match.Sources[1] = netip.MustParsePrefix("10.0.0.0/8")
	in.Rules[1].Rule.Action.Alternatives[0] = "mutated"
	lib[0].Members[0].ID = "mutated"
	if want.Policy.Default.Egress != "default" || want.Policy.Rules[0].Match.Protocols[0] != 6 || want.Policy.Rules[0].Match.DestinationPorts[0].First != 443 || want.Policy.Rules[0].Action.Alternatives[0] != "backup" || want.AddressSources[0].Sources[0].DirectPrefixes[0] != netip.MustParsePrefix("192.0.2.0/24") || want.AddressSources[0].Sources[0].GroupSources[0].Path[0].MemberID == "mutated" {
		t.Fatalf("result aliases inputs: %#v", want)
	}
	// Mutating a returned provenance path cannot change the caller's library.
	want.AddressSources[0].Sources[0].GroupSources[0].Path[0].MemberID = "changed-result"
	if lib[0].Members[0].ID != "mutated" {
		t.Fatal("provenance path aliases input")
	}
}

func TestResolveGroupedPolicyRejectsInvalidInputs(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*domain.GroupedPolicy, *[]domain.AddressGroup)
	}{
		{"blank tenant", func(p *domain.GroupedPolicy, l *[]domain.AddressGroup) { p.TenantID = " " }},
		{"missing default", func(p *domain.GroupedPolicy, l *[]domain.AddressGroup) { p.Default = nil }},
		{"invalid default", func(p *domain.GroupedPolicy, l *[]domain.AddressGroup) { p.Default.Kind = "unknown" }},
		{"duplicate ID", func(p *domain.GroupedPolicy, l *[]domain.AddressGroup) { p.Rules[0].Rule.ID = p.Rules[1].Rule.ID }},
		{"duplicate order", func(p *domain.GroupedPolicy, l *[]domain.AddressGroup) { p.Rules[0].Rule.Order = p.Rules[1].Rule.Order }},
		{"cross tenant ref", func(p *domain.GroupedPolicy, l *[]domain.AddressGroup) { p.Rules[1].SourceGroups[0].TenantID = "b" }},
		{"missing group", func(p *domain.GroupedPolicy, l *[]domain.AddressGroup) {
			p.Rules[1].SourceGroups[0].GroupID = "missing"
		}},
		{"empty group", func(p *domain.GroupedPolicy, l *[]domain.AddressGroup) { (*l)[0].Members = nil }},
		{"cycle", func(p *domain.GroupedPolicy, l *[]domain.AddressGroup) {
			(*l)[1].Members = []domain.AddressGroupMember{addressLink("cycle", "a", "source")}
		}},
		{"invalid direct prefix", func(p *domain.GroupedPolicy, l *[]domain.AddressGroup) {
			p.Rules[1].Rule.Match.Sources = []netip.Prefix{{}}
		}},
		{"invalid empty negation", func(p *domain.GroupedPolicy, l *[]domain.AddressGroup) { p.Rules[0].Rule.Match.NegateSources = true }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, lib := groupedFixture()
			tt.mutate(&p, &lib)
			got, err := ResolveGroupedPolicy(p, lib)
			if err == nil || !reflect.DeepEqual(got, domain.ResolvedPolicy{}) {
				t.Fatalf("want error and no partial result, got %#v, %v", got, err)
			}
		})
	}
}

func TestResolveGroupedPolicyNegationAndTenantScope(t *testing.T) {
	in, lib := groupedFixture()
	in.Rules[1].Rule.Match.NegateSources = true
	got, err := ResolveGroupedPolicy(in, lib)
	if err != nil || !got.Policy.Rules[0].Match.NegateSources {
		t.Fatalf("negation lost: %#v, %v", got, err)
	}
	decision, err := EvaluatePolicy(got.Policy, baseFlow(), map[string]bool{"later": true})
	if err != nil || decision.RuleID != "later" {
		t.Fatalf("negated group should exclude matching source: %#v, %v", decision, err)
	}
	in.TenantID = "b"
	in.Rules = []domain.GroupedPolicyRule{{Rule: domain.Rule{ID: "r", Action: route("out")}, SourceGroups: []domain.AddressGroupRef{addressRef("b", "source")}}}
	got, err = ResolveGroupedPolicy(in, lib)
	if err != nil || !reflect.DeepEqual(got.Policy.Rules[0].Match.Sources, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}) {
		t.Fatalf("same group ID should resolve in its own tenant: %#v, %v", got, err)
	}
}

func TestResolveGroupedPolicyBoundsTotalWork(t *testing.T) {
	lib := []domain.AddressGroup{{TenantID: "a", ID: "g", Members: []domain.AddressGroupMember{addressLeaf("leaf", "192.0.2.0/24")}}}
	for i := 0; i < 10; i++ {
		lib = append(lib, domain.AddressGroup{TenantID: "a", ID: fmt.Sprint(i)})
	}
	p := domain.GroupedPolicy{TenantID: "a", Default: ref(route("default"))}
	// Each rule charges its own fields plus one library scan and expansion, so
	// the count is derived from the shared budget instead of hard-coded.
	for i := 0; i < MaxAddressGroupWork/16+1; i++ {
		p.Rules = append(p.Rules, domain.GroupedPolicyRule{Rule: domain.Rule{ID: fmt.Sprint(i), Order: int64(i), Action: route("out")}, SourceGroups: []domain.AddressGroupRef{addressRef("a", "g")}})
	}
	got, err := ResolveGroupedPolicy(p, lib)
	if err == nil || !strings.Contains(err.Error(), "maximum work") || !reflect.DeepEqual(got, domain.ResolvedPolicy{}) {
		t.Fatalf("repeated expansions must share budget: %#v, %v", got, err)
	}
}

func TestResolveGroupedPolicyIgnoresUnrelatedTenantData(t *testing.T) {
	in, lib := groupedFixture()
	want, err := ResolveGroupedPolicy(in, lib)
	if err != nil {
		t.Fatal(err)
	}
	// Even duplicate records in another tenant, in excess of the whole
	// budget, cannot affect this tenant's valid policy or exhaust it.
	for range MaxAddressGroupWork + 1 {
		lib = append(lib, domain.AddressGroup{TenantID: "other", ID: "duplicate"})
	}
	got, err := ResolveGroupedPolicy(in, lib)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("unrelated tenant data changed resolution: %#v, %v", got, err)
	}
}

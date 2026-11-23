package compiler

import (
	"errors"
	"net/netip"
	"reflect"
	"testing"

	"switchyard/internal/domain"
)

func ref[T any](v T) *T { return &v }
func route(target string, alternatives ...string) domain.Action {
	return domain.Action{Kind: domain.ActionRoute, Egress: target, Alternatives: alternatives}
}
func baseFlow() domain.Flow {
	return domain.Flow{Source: netip.MustParseAddr("192.0.2.10"), Destination: netip.MustParseAddr("198.51.100.8"), Protocol: ref(uint8(6)), DestinationPort: ref(uint16(443))}
}
func basePolicy() domain.Policy {
	return domain.Policy{Default: ref(route("default")), Rules: []domain.Rule{
		{ID: "second", Order: 20, Action: route("second")},
		{ID: "first", Order: 10, Match: domain.Match{Destinations: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}}, Action: route("primary", "backup-a", "backup-b")},
	}}
}

func TestFirstMatchingRuleAndExplicitFallback(t *testing.T) {
	available := map[string]bool{"primary": true, "backup-a": true, "backup-b": true, "second": true, "default": true}
	tests := []struct {
		name    string
		changes map[string]bool
		want    domain.Decision
	}{
		{"primary", nil, domain.Decision{RuleID: "first", Action: domain.ActionRoute, Egress: "primary", Reason: domain.ReasonRouted, Tried: []string{"primary"}}},
		{"first alternative", map[string]bool{"primary": false}, domain.Decision{RuleID: "first", Action: domain.ActionRoute, Egress: "backup-a", Reason: domain.ReasonRouted, Tried: []string{"primary", "backup-a"}}},
		{"later alternative", map[string]bool{"primary": false, "backup-a": false}, domain.Decision{RuleID: "first", Action: domain.ActionRoute, Egress: "backup-b", Reason: domain.ReasonRouted, Tried: []string{"primary", "backup-a", "backup-b"}}},
		{"unavailable does not fall through", map[string]bool{"primary": false, "backup-a": false, "backup-b": false}, domain.Decision{RuleID: "first", Action: domain.ActionBlock, Reason: domain.ReasonUnavailable, Tried: []string{"primary", "backup-a", "backup-b"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			availability := make(map[string]bool)
			for key, val := range available {
				availability[key] = val
			}
			for key, val := range tt.changes {
				availability[key] = val
			}
			got, err := EvaluatePolicy(basePolicy(), baseFlow(), availability)
			if err != nil || !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %#v, %v; want %#v", got, err, tt.want)
			}
		})
	}
}

func TestUnavailableMatchedEgressWithoutAlternativesBlocks(t *testing.T) {
	policy := basePolicy()
	policy.Rules[1].Action = route("primary")
	got, err := EvaluatePolicy(policy, baseFlow(), map[string]bool{
		"primary": false,
		"second":  true,
		"default": true,
	})
	want := domain.Decision{RuleID: "first", Action: domain.ActionBlock, Reason: domain.ReasonUnavailable, Tried: []string{"primary"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, %v; want %#v", got, err, want)
	}
}

func TestUnknownEgressStopsSelection(t *testing.T) {
	flow := baseFlow()
	policy := domain.Policy{
		Rules: []domain.Rule{
			{ID: "first", Order: 10, Action: route("primary", "backup-a", "backup-b")},
			{ID: "later", Order: 20, Action: route("later")},
		},
		Default: ref(route("default")),
	}
	tests := []struct {
		name         string
		availability map[string]bool
		wantTarget   string
		wantTried    []string
		wantDecision domain.Decision
	}{
		{"unknown primary prevents backup", map[string]bool{"backup-a": true, "later": true, "default": true}, "primary", []string{"primary"}, domain.Decision{}},
		{"unknown backup prevents later backup", map[string]bool{"primary": false, "backup-b": true, "later": true, "default": true}, "backup-a", []string{"primary", "backup-a"}, domain.Decision{}},
		{"nil snapshot is unknown", nil, "primary", []string{"primary"}, domain.Decision{}},
		{"available primary ignores unknown backup", map[string]bool{"primary": true}, "", nil, domain.Decision{RuleID: "first", Action: domain.ActionRoute, Egress: "primary", Reason: domain.ReasonRouted, Tried: []string{"primary"}}},
		{"unavailable primary permits known backup", map[string]bool{"primary": false, "backup-a": true}, "", nil, domain.Decision{RuleID: "first", Action: domain.ActionRoute, Egress: "backup-a", Reason: domain.ReasonRouted, Tried: []string{"primary", "backup-a"}}},
		{"all explicitly unavailable", map[string]bool{"primary": false, "backup-a": false, "backup-b": false}, "", nil, domain.Decision{RuleID: "first", Action: domain.ActionBlock, Reason: domain.ReasonUnavailable, Tried: []string{"primary", "backup-a", "backup-b"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := EvaluatePolicy(policy, flow, tt.availability)
			if tt.wantTarget == "" {
				if err != nil || !reflect.DeepEqual(got, tt.wantDecision) {
					t.Fatalf("got %#v, %v; want %#v", got, err, tt.wantDecision)
				}
				return
			}
			var unknown *UnknownEgressError
			if !errors.As(err, &unknown) {
				t.Fatalf("expected UnknownEgressError, got %#v, %v", got, err)
			}
			if unknown.Target != tt.wantTarget || unknown.RuleID != "first" || unknown.Default || !reflect.DeepEqual(unknown.Tried, tt.wantTried) {
				t.Fatalf("unexpected unknown egress diagnostic: %#v", unknown)
			}
			if !reflect.DeepEqual(got, domain.Decision{}) {
				t.Fatalf("unknown egress produced executable decision %#v", got)
			}
		})
	}
}

func TestUnknownDefaultEgressAndBlockWithoutAvailability(t *testing.T) {
	policy := domain.Policy{Default: ref(route("primary", "backup"))}
	got, err := EvaluatePolicy(policy, baseFlow(), map[string]bool{"primary": false})
	var unknown *UnknownEgressError
	if !errors.As(err, &unknown) || unknown.Target != "backup" || !unknown.Default || unknown.RuleID != "" || !reflect.DeepEqual(unknown.Tried, []string{"primary", "backup"}) {
		t.Fatalf("unexpected default diagnostic: %#v, %v", unknown, err)
	}
	if !reflect.DeepEqual(got, domain.Decision{}) {
		t.Fatalf("unknown default produced executable decision %#v", got)
	}
	policy.Default = ref(domain.Action{Kind: domain.ActionBlock})
	got, err = EvaluatePolicy(policy, baseFlow(), nil)
	if err != nil || !got.Default || got.Action != domain.ActionBlock || got.Reason != domain.ReasonBlocked {
		t.Fatalf("explicit block must not require availability: %#v, %v", got, err)
	}
	policy.Rules = []domain.Rule{{ID: "deny", Action: domain.Action{Kind: domain.ActionBlock}}}
	got, err = EvaluatePolicy(policy, baseFlow(), nil)
	if err != nil || got.RuleID != "deny" || got.Default || got.Action != domain.ActionBlock || got.Reason != domain.ReasonBlocked {
		t.Fatalf("matched block must not require availability: %#v, %v", got, err)
	}
}

func TestDefaultAndBlock(t *testing.T) {
	policy := basePolicy()
	policy.Rules = policy.Rules[1:]
	flow := baseFlow()
	flow.Destination = netip.MustParseAddr("203.0.113.1")
	got, err := EvaluatePolicy(policy, flow, map[string]bool{"default": true})
	if err != nil || !got.Default || got.Egress != "default" || got.Action != domain.ActionRoute {
		t.Fatalf("unexpected default: %#v, %v", got, err)
	}
	got, err = EvaluatePolicy(policy, flow, map[string]bool{"default": false})
	if err != nil || !got.Default || got.Action != domain.ActionBlock || got.Reason != domain.ReasonUnavailable {
		t.Fatalf("unavailable default: %#v, %v", got, err)
	}
	policy.Rules[0].Action = domain.Action{Kind: domain.ActionBlock}
	got, err = EvaluatePolicy(policy, baseFlow(), map[string]bool{"default": true})
	if err != nil || got.RuleID != "first" || got.Action != domain.ActionBlock || got.Reason != domain.ReasonBlocked {
		t.Fatalf("explicit block: %#v, %v", got, err)
	}
}

func TestMatchConjunctionAlternativesAndNegation(t *testing.T) {
	flow := baseFlow()
	match := domain.Match{
		Sources:      []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("192.0.2.0/24")},
		Destinations: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, NegateDestinations: true,
		Protocols: []uint8{6, 17}, DestinationPorts: []domain.PortRange{{First: 80, Last: 80}, {First: 443, Last: 443}},
	}
	policy := domain.Policy{Default: ref(domain.Action{Kind: domain.ActionBlock}), Rules: []domain.Rule{{ID: "selected", Match: match, Action: route("selected")}}}
	availability := map[string]bool{"selected": true}
	got, err := EvaluatePolicy(policy, flow, availability)
	if err != nil || got.RuleID != "selected" {
		t.Fatalf("expected combined match, got %#v, %v", got, err)
	}
	flow.Destination = netip.MustParseAddr("203.0.113.5")
	got, err = EvaluatePolicy(policy, flow, availability)
	if err != nil || !got.Default || got.Action != domain.ActionBlock {
		t.Fatalf("negation must exclude address, got %#v, %v", got, err)
	}
	flow = baseFlow()
	flow.DestinationPort = ref(uint16(444))
	got, err = EvaluatePolicy(policy, flow, availability)
	if err != nil || !got.Default {
		t.Fatalf("all populated fields must match, got %#v, %v", got, err)
	}
}

func TestInvalidInputsAreRejected(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*domain.Policy, *domain.Flow)
	}{
		{"missing default", func(p *domain.Policy, f *domain.Flow) { p.Default = nil }},
		{"unknown default action", func(p *domain.Policy, f *domain.Flow) { p.Default.Kind = "other" }},
		{"route without target", func(p *domain.Policy, f *domain.Flow) { p.Default.Egress = "" }},
		{"repeated target", func(p *domain.Policy, f *domain.Flow) { p.Rules[1].Action.Alternatives = []string{"primary"} }},
		{"block with target", func(p *domain.Policy, f *domain.Flow) { p.Default.Kind = domain.ActionBlock }},
		{"duplicate order", func(p *domain.Policy, f *domain.Flow) { p.Rules[0].Order = p.Rules[1].Order }},
		{"duplicate id", func(p *domain.Policy, f *domain.Flow) { p.Rules[0].ID = p.Rules[1].ID }},
		{"invalid later rule", func(p *domain.Policy, f *domain.Flow) { p.Rules[0].Action.Kind = "unknown" }},
		{"negated empty condition", func(p *domain.Policy, f *domain.Flow) { p.Rules[0].Match.NegateSources = true }},
		{"invalid prefix", func(p *domain.Policy, f *domain.Flow) { p.Rules[0].Match.Sources = []netip.Prefix{{}} }},
		{"invalid port range", func(p *domain.Policy, f *domain.Flow) {
			p.Rules[0].Match.DestinationPorts = []domain.PortRange{{First: 100, Last: 90}}
		}},
		{"unknown protocol", func(p *domain.Policy, f *domain.Flow) {
			p.Rules[1].Match.Protocols = []uint8{6}
			f.Protocol = nil
			f.DestinationPort = nil
		}},
		{"unknown port", func(p *domain.Policy, f *domain.Flow) {
			p.Rules[1].Match.DestinationPorts = []domain.PortRange{{First: 80, Last: 80}}
			f.DestinationPort = nil
		}},
		{"missing address", func(p *domain.Policy, f *domain.Flow) { f.Source = netip.Addr{} }},
		{"mixed address family", func(p *domain.Policy, f *domain.Flow) { f.Destination = netip.IPv6Loopback() }},
		{"mapped source", func(p *domain.Policy, f *domain.Flow) { f.Source = netip.MustParseAddr("::ffff:192.0.2.1") }},
		{"mapped prefix", func(p *domain.Policy, f *domain.Flow) {
			p.Rules[0].Match.Sources = []netip.Prefix{netip.MustParsePrefix("::ffff:192.0.2.0/120")}
		}},
		{"scoped IPv6", func(p *domain.Policy, f *domain.Flow) {
			f.Source = netip.MustParseAddr("fe80::1%eth0")
			f.Destination = netip.MustParseAddr("fe80::2%eth0")
		}},
		{"unknown negated port", func(p *domain.Policy, f *domain.Flow) {
			p.Rules[1].Match.DestinationPorts = []domain.PortRange{{First: 80, Last: 80}}
			p.Rules[1].Match.NegateDestinationPorts = true
			f.DestinationPort = nil
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, f := basePolicy(), baseFlow()
			tt.mutate(&p, &f)
			if got, err := EvaluatePolicy(p, f, map[string]bool{"primary": true}); err == nil {
				t.Fatalf("expected rejection, got %#v", got)
			}
		})
	}
}

func TestProtocolAndPortConsistency(t *testing.T) {
	for _, protocol := range []uint8{6, 17, 132} {
		flow := baseFlow()
		flow.Protocol = ref(protocol)
		policy := basePolicy()
		policy.Rules[1].Match.DestinationPorts = []domain.PortRange{{First: 443, Last: 443}}
		if _, err := EvaluatePolicy(policy, flow, map[string]bool{"primary": true}); err != nil {
			t.Fatalf("protocol %d should support ports: %v", protocol, err)
		}
	}
	for _, protocol := range []*uint8{nil, ref(uint8(1)), ref(uint8(58))} {
		flow := baseFlow()
		flow.Protocol = protocol
		if _, err := EvaluatePolicy(basePolicy(), flow, nil); err == nil {
			t.Fatalf("protocol %v with port should be rejected", protocol)
		}
		flow.DestinationPort = nil
		policy := basePolicy()
		policy.Rules[1].Match.DestinationPorts = []domain.PortRange{{First: 443, Last: 443}}
		if _, err := EvaluatePolicy(policy, flow, nil); err == nil {
			t.Fatalf("port rule with protocol %v should be rejected", protocol)
		}
	}
}

func TestNegatedAddressNeedsMatchingFamily(t *testing.T) {
	tests := []struct {
		name   string
		source bool
		ipv6   bool
	}{
		{"IPv4 source prefix against IPv6", true, true},
		{"IPv4 destination prefix against IPv6", false, true},
		{"IPv6 source prefix against IPv4", true, false},
		{"IPv6 destination prefix against IPv4", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			flow := baseFlow()
			prefix := netip.MustParsePrefix("2001:db8::/32")
			if tt.ipv6 {
				flow.Source = netip.MustParseAddr("2001:db8::1")
				flow.Destination = netip.MustParseAddr("2001:db8::2")
				prefix = netip.MustParsePrefix("192.0.2.0/24")
			}
			policy := domain.Policy{Default: ref(route("default")), Rules: []domain.Rule{{ID: "rule", Action: route("out")}}}
			if tt.source {
				policy.Rules[0].Match.Sources = []netip.Prefix{prefix}
				policy.Rules[0].Match.NegateSources = true
			} else {
				policy.Rules[0].Match.Destinations = []netip.Prefix{prefix}
				policy.Rules[0].Match.NegateDestinations = true
			}
			if _, err := EvaluatePolicy(policy, flow, nil); err == nil {
				t.Fatal("expected rejection of negated field without flow address family")
			}
		})
	}
}

func TestOrderedEvaluationWithUnknownFields(t *testing.T) {
	port80 := []domain.PortRange{{First: 80, Last: 80}}
	block := domain.Action{Kind: domain.ActionBlock}
	tests := []struct {
		name        string
		flow        domain.Flow
		rules       []domain.Rule
		wantRule    string
		wantDefault bool
		wantErr     bool
	}{
		{
			name:     "matched earlier rule does not require later port",
			flow:     domain.Flow{Source: netip.MustParseAddr("192.0.2.1"), Destination: netip.MustParseAddr("198.51.100.1")},
			rules:    []domain.Rule{{ID: "later", Order: 20, Match: domain.Match{DestinationPorts: port80}, Action: block}, {ID: "first", Order: 10, Action: block}},
			wantRule: "first",
		},
		{
			name:     "ICMP cannot match TCP rule even when port is unknown",
			flow:     domain.Flow{Source: netip.MustParseAddr("192.0.2.1"), Destination: netip.MustParseAddr("198.51.100.1"), Protocol: ref(uint8(1))},
			rules:    []domain.Rule{{ID: "tcp", Order: 10, Match: domain.Match{Protocols: []uint8{6}, DestinationPorts: port80}, Action: block}, {ID: "icmp", Order: 20, Match: domain.Match{Protocols: []uint8{1}}, Action: block}},
			wantRule: "icmp",
		},
		{
			name:    "unknown port in potentially matching higher priority rule blocks later rule",
			flow:    domain.Flow{Source: netip.MustParseAddr("192.0.2.1"), Destination: netip.MustParseAddr("198.51.100.1"), Protocol: ref(uint8(6))},
			rules:   []domain.Rule{{ID: "tcp", Order: 10, Match: domain.Match{Protocols: []uint8{6}, DestinationPorts: port80}, Action: block}, {ID: "later", Order: 20, Action: block}},
			wantErr: true,
		},
		{
			name:    "negated unknown port cannot fall through to default",
			flow:    domain.Flow{Source: netip.MustParseAddr("192.0.2.1"), Destination: netip.MustParseAddr("198.51.100.1"), Protocol: ref(uint8(6))},
			rules:   []domain.Rule{{ID: "not80", Match: domain.Match{DestinationPorts: port80, NegateDestinationPorts: true}, Action: block}},
			wantErr: true,
		},
		{
			name:        "definite destination mismatch dominates unknown port",
			flow:        domain.Flow{Source: netip.MustParseAddr("192.0.2.1"), Destination: netip.MustParseAddr("198.51.100.1"), Protocol: ref(uint8(6))},
			rules:       []domain.Rule{{ID: "different", Match: domain.Match{Destinations: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, DestinationPorts: port80}, Action: block}},
			wantDefault: true,
		},
		{
			name:        "protocol mismatch dominates earlier unknown negated address family",
			flow:        domain.Flow{Source: netip.MustParseAddr("2001:db8::1"), Destination: netip.MustParseAddr("2001:db8::2"), Protocol: ref(uint8(1))},
			rules:       []domain.Rule{{ID: "different", Match: domain.Match{Sources: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, NegateSources: true, Protocols: []uint8{6}}, Action: block}},
			wantDefault: true,
		},
		{
			name:    "unknown negated address family cannot fall through",
			flow:    domain.Flow{Source: netip.MustParseAddr("2001:db8::1"), Destination: netip.MustParseAddr("2001:db8::2")},
			rules:   []domain.Rule{{ID: "ambiguous", Match: domain.Match{Sources: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, NegateSources: true}, Action: block}},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := domain.Policy{Rules: tt.rules, Default: ref(route("default"))}
			got, err := EvaluatePolicy(p, tt.flow, map[string]bool{"default": true})
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected unknown-field error, got %#v", got)
				}
				return
			}
			if err != nil || got.RuleID != tt.wantRule || got.Default != tt.wantDefault {
				t.Fatalf("got %#v, %v; want rule %q default %v", got, err, tt.wantRule, tt.wantDefault)
			}
		})
	}
}

func TestInputOrderIsNotMutatedAndBindingIsIndependent(t *testing.T) {
	one, two := basePolicy(), basePolicy()
	two.Rules[1].Action = route("other")
	original := append([]domain.Rule(nil), one.Rules...)
	flow := baseFlow()
	first, err := EvaluatePolicy(one, flow, map[string]bool{"primary": true, "other": true})
	if err != nil {
		t.Fatal(err)
	}
	second, err := EvaluatePolicy(two, flow, map[string]bool{"primary": true, "other": true})
	if err != nil {
		t.Fatal(err)
	}
	if first.Egress != "primary" || second.Egress != "other" {
		t.Fatalf("policies interfered: %#v %#v", first, second)
	}
	if !reflect.DeepEqual(original, one.Rules) {
		t.Fatalf("evaluation changed caller rule order")
	}
}

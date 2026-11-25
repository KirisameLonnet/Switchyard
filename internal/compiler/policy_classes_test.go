package compiler

import (
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"switchyard/internal/domain"
)

func TestPolicyTrafficClassesRejectUnboundedOrInvalidInput(t *testing.T) {
	block := domain.Action{Kind: domain.ActionBlock}
	rule := domain.Rule{ID: "large", Order: 1, Action: block}
	for i := range 150 {
		rule.Match.Sources = append(rule.Match.Sources, netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), 32))
		rule.Match.Destinations = append(rule.Match.Destinations, netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), 32))
	}
	policy := domain.Policy{Default: &block, Rules: []domain.Rule{rule}}
	if classes, err := ClassifyPolicyTraffic(policy, netip.MustParsePrefix("192.0.2.0/24")); len(classes) != 0 || !errors.Is(err, ErrPolicyClassLimit) {
		t.Fatalf("oversized input returned %d classes, %v", len(classes), err)
	}
	for _, source := range []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("::ffff:192.0.2.1/128"), {}} {
		classes, err := ClassifyPolicyTraffic(policy, source)
		var diagnostic CompileDiagnostic
		if len(classes) != 0 || !errors.As(err, &diagnostic) || diagnostic.Code != "ambiguous-identity" {
			t.Fatalf("invalid source %s returned %d classes, %v", source, len(classes), err)
		}
	}
	if classes, err := ClassifyPolicyTraffic(domain.Policy{}, netip.MustParsePrefix("192.0.2.0/24")); len(classes) != 0 || err == nil {
		t.Fatalf("invalid intent returned %d classes, %v", len(classes), err)
	}
}

func TestPolicyTrafficClassesCoverSelectorsAndFallback(t *testing.T) {
	prefix := netip.MustParsePrefix
	block := domain.Action{Kind: domain.ActionBlock}
	route := domain.Action{Kind: domain.ActionRoute, Egress: "primary", Alternatives: []string{"second", "third"}}
	fallback := domain.Action{Kind: domain.ActionRoute, Egress: "default", Alternatives: []string{"backup"}}
	policy := domain.Policy{Default: &fallback, Rules: []domain.Rule{
		{ID: "route", Order: 20, Action: route, Match: domain.Match{
			Destinations: []netip.Prefix{prefix("198.51.100.0/25"), prefix("2001:db8:2::/65")},
			Protocols:    []uint8{6, 17}, DestinationPorts: []domain.PortRange{{First: 80, Last: 90}},
		}},
		{ID: "deny", Order: 10, Action: block, Match: domain.Match{
			Sources:      []netip.Prefix{prefix("192.0.2.0/31"), prefix("2001:db8:1::/127")},
			Destinations: []netip.Prefix{prefix("198.51.100.5/32"), prefix("2001:db8:2::5/128")}, NegateDestinations: true,
		}},
	}}
	compiledRules, err := orderedPolicyRules(policy)
	if err != nil {
		t.Fatal(err)
	}
	for _, addresses := range [][3]string{
		{"192.0.2.0/29", "198.51.100.0", "198.51.100.129"},
		{"2001:db8:1::/125", "2001:db8:2::", "2001:db8:2:0:8000::1"},
	} {
		source := prefix(addresses[0])
		classes, err := ClassifyPolicyTraffic(policy, source)
		if err != nil {
			t.Fatal(err)
		}
		ordered := policy
		ordered.Rules = slices.Clone(policy.Rules)
		slices.Reverse(ordered.Rules)
		again, err := ClassifyPolicyTraffic(ordered, source)
		data, _ := json.Marshal(classes)
		repeated, _ := json.Marshal(again)
		if err != nil || string(data) != string(repeated) {
			t.Fatal("classification changed when input order changed without changing rule order")
		}
		first, last := netip.MustParseAddr(addresses[1]), netip.MustParseAddr(addresses[2])
		for input := source.Addr(); source.Contains(input); input = input.Next() {
			for _, dest := range []netip.Addr{first.Prev(), first, first.Next(), last.Prev(), last} {
				for n := range 256 {
					protocol := uint8(n)
					if hasPorts(protocol) {
						for _, port := range []uint16{0, 79, 80, 90, 91, 65535} {
							assertTrafficClass(t, classes, compiledRules, fallback, input, dest, protocol, &port)
						}
					} else {
						assertTrafficClass(t, classes, compiledRules, fallback, input, dest, protocol, nil)
					}
				}
			}
		}
	}
}

func TestPolicyTrafficClassesDoNotCoverMappedIPv6OrGuessUnknown(t *testing.T) {
	block := domain.Action{Kind: domain.ActionBlock}
	policy := domain.Policy{Default: &block, Rules: []domain.Rule{{ID: "needs-port", Order: 1, Action: block,
		Match: domain.Match{DestinationPorts: []domain.PortRange{{First: 443, Last: 443}}}}}}
	classes, err := ClassifyPolicyTraffic(policy, netip.MustParsePrefix("::/0"))
	if err != nil {
		t.Fatal(err)
	}
	mapped := netip.MustParseAddr("::ffff:192.0.2.1")
	var unknown bool
	for _, class := range classes {
		if withinClass(class.Source, mapped) || withinClass(class.Destination, mapped) {
			t.Fatal("IPv4-mapped IPv6 leaked into the valid address space")
		}
		if slices.Contains(class.Protocols, uint16(58)) {
			unknown = true
			if class.Action != nil || class.Diagnostic == "" || class.RuleID != "needs-port" {
				t.Fatal("unknown transport field was treated as a block action")
			}
		}
	}
	if !unknown {
		t.Fatal("non-transport traffic disappeared")
	}
}

func assertTrafficClass(t *testing.T, classes []PolicyTrafficClass, rules []domain.Rule, fallback domain.Action, source, dest netip.Addr, protocol uint8, port *uint16) {
	t.Helper()
	want, ruleID, err := matchedPolicyAction(fallback, rules, domain.Flow{Source: source, Destination: dest, Protocol: &protocol, DestinationPort: port})
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, class := range classes {
		if !withinClass(class.Source, source) || !withinClass(class.Destination, dest) || !slices.Contains(class.Protocols, uint16(protocol)) {
			continue
		}
		if port == nil && class.Ports != nil || port != nil && (class.Ports == nil || *port < class.Ports.First || *port > class.Ports.Last) {
			continue
		}
		count++
		if class.Action == nil || !reflect.DeepEqual(want, *class.Action) || ruleID != class.RuleID {
			t.Fatalf("class did not preserve the first match for %s -> %s protocol %d", source, dest, protocol)
		}
	}
	if count != 1 {
		t.Fatalf("expected one class, found %d for %s -> %s protocol %d", count, source, dest, protocol)
	}
}

func withinClass(class AddressClass, address netip.Addr) bool {
	return class.First.Compare(address) <= 0 && class.Last.Compare(address) >= 0
}

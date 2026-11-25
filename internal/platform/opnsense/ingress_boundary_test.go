package opnsense

import (
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestGuardedIngressRequiresOwnedPassBeforeDenyAndNoEarlierBypass(t *testing.T) {
	const uuid = "8eb12c60-139b-48df-a9eb-234315f1e89f"
	const allowed = `pass in quick on epair0a route-to (epair1a 198.51.100.14) inet proto tcp from 192.0.2.42 to 203.0.113.70 port = 43202 flags S/SA keep state label "` + uuid + `"`
	const guard = `block drop in quick on epair0a inet from 192.0.2.42 to any label "acdbb900b50d8fb4ae21ddfdc609ecf8"`
	const fallback = `pass in quick on epair0a inet from (epair0a:network) to any flags S/SA keep state`
	scope := ingressBoundary{device: "epair0a", source: netip.MustParseAddr("192.0.2.42"), groups: map[string]bool{"epair": true}, allows: []domain.OPNsenseFilterRule{testManagedPFRule(uuid)}}
	for _, tc := range []struct {
		name  string
		rules []string
		valid bool
	}{
		{"exact pass and guarded fallback", []string{"scrub in all fragment reassemble", "block drop in log inet all", allowed, guard, fallback}, true},
		{"disjoint passes", []string{
			"pass out log all flags S/SA keep state", "pass in log quick inet6 proto ipv6-icmp all icmp6-type unreach keep state",
			"pass in log quick on other inet from any to any", "pass in log quick on ! epair0a inet from any to any",
			"pass in quick on epair0a inet from 192.0.2.96/28 to any", allowed, guard,
		}, true},
		{"missing exact guard", []string{allowed, fallback}, false},
		{"broad pass earlier", []string{allowed, fallback, guard}, false},
		{"guard precedes owned pass", []string{guard, allowed}, false},
		{"earlier group pass", []string{"pass in quick on epair inet from any to any", allowed, guard}, false},
		{"earlier all group pass", []string{"pass in quick on all inet from any to any", allowed, guard}, false},
		{"negated other group", []string{"pass in quick on ! other inet from any to any", allowed, guard}, false},
		{"source could match", []string{"pass in quick on epair0a inet from 192.0.2.0/24 to any", allowed, guard}, false},
		{"negative source could match", []string{"pass in quick on epair0a inet from ! 192.0.2.44 to any", allowed, guard}, false},
		{"unknown source", []string{"pass in quick on epair0a inet from <foreign_table> to any", allowed, guard}, false},
		{"earlier anchor", []string{`anchor "foreign" in on epair0a all`, allowed, guard}, false},
		{"duplicate owned pass", []string{allowed, allowed, guard}, false},
		{"selector differs", []string{strings.Replace(allowed, "43202", "43203", 1), guard}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if valid := scope.authorizedOrder(strings.Join(tc.rules, "\n")); valid != tc.valid {
				t.Fatalf("boundary validity %v, want %v", valid, tc.valid)
			}
		})
	}
}

func testManagedPFRule(uuid string) domain.OPNsenseFilterRule {
	return domain.OPNsenseFilterRule{
		UUID: uuid, Lease: "managed", ModelDigest: strings.Repeat("a", 64), Family: "inet", InterfaceKey: "lan", Device: "epair0a",
		Sequence: 100, Protocol: "tcp", Source: netip.MustParseAddr("192.0.2.42"), Destination: netip.MustParseAddr("203.0.113.70"), DestinationPort: 43202,
		CurrentGateway: domain.OPNsenseGateway{Name: "A", InterfaceKey: "opt1", Device: "epair1a", NextHop: netip.MustParseAddr("198.51.100.14")},
		TargetGateway:  domain.OPNsenseGateway{Name: "B", InterfaceKey: "opt2", Device: "epair2a", NextHop: netip.MustParseAddr("198.51.101.15")},
	}
}

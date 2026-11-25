package opnsense

import (
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestSelectActiveRuleRequiresExactUniquePass(t *testing.T) {
	const uuid = "8eb12c60-139b-48df-a9eb-234315f1e89f"
	const active = `pass in quick on epair0a route-to (epair1a 198.51.100.14) inet proto tcp from 192.0.2.42 to 203.0.113.70 port = 43202 flags S/SA keep state label "` + uuid + `"`
	rule := domain.OPNsenseFilterRule{UUID: uuid, Device: "epair0a", Family: "inet", Protocol: "tcp", DestinationPort: 43202,
		Source: netip.MustParseAddr("192.0.2.42"), Destination: netip.MustParseAddr("203.0.113.70"),
		CurrentGateway: domain.OPNsenseGateway{Device: "epair1a", NextHop: netip.MustParseAddr("198.51.100.14")}}
	if position, digest := selectActiveRule("block drop all\n"+active+"\n", rule); position != 2 || digest != hashObservation(active) {
		t.Fatalf("valid pass returned position %d and digest %q", position, digest)
	}
	for _, change := range []struct{ old, replacement string }{
		{"pass in quick", "block drop in quick"}, {"epair0a", "epair0b"},
		{"198.51.100.14", "198.51.100.15"}, {"192.0.2.42", "192.0.2.0/24"},
		{"port = 43202", "port = 43201"}, {"flags S/SA", "flags any"},
		{"keep state", "keep state (if-bound)"}, {uuid, "7eb12c60-139b-48df-a9eb-234315f1e89f"},
		{"keep state", "keep state tagged foreign"},
	} {
		if position, digest := selectActiveRule(strings.Replace(active, change.old, change.replacement, 1), rule); position != 0 || digest != "" {
			t.Errorf("substituting %q with %q matched an unrelated rule", change.old, change.replacement)
		}
	}
	if position, digest := selectActiveRule(active+"\n"+active, rule); position != 0 || digest != "" {
		t.Fatal("duplicate native label produced evidence")
	}
}

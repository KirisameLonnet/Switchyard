package opnsense

import (
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestManagedGatewayStatesRejectUnprovedStateForManagedHost(t *testing.T) {
	rule := testManagedPFRule("8eb12c60-139b-48df-a9eb-234315f1e89f")
	proofs := []domain.OPNsenseRuleEvidence{{SchemaVersion: domain.OPNsenseRuleEvidenceSchema, SystemVersion: domain.OPNsenseScopedRuleVersion,
		Rule: rule, PFRulePosition: 3, PFRuleDigest: strings.Repeat("a", 64), PFRulesDigest: strings.Repeat("b", 64)}}
	const tuple = "all tcp 203.0.113.70:43202 <- 192.0.2.42:45001     TIME_WAIT:TIME_WAIT\n"
	const old = "   id: 0123456789abcdef creatorid: 0123abcd route-to: 198.51.100.14@epair1a\n   origif: epair0a\n"
	const next = "   id: 0123456789abcdef creatorid: 0123abcd route-to: 198.51.101.15@epair2a\n   origif: epair0a\n"
	const forwarded = "all tcp 192.0.2.42:45001 -> 203.0.113.70:43202       FIN_WAIT_2:FIN_WAIT_2\n   id: 0123456789abcfed creatorid: 0123abcd\n   origif: epair1a\n"
	const unrelated = "all tcp 203.0.113.70:43208 <- 192.0.2.44:45001     ESTABLISHED:ESTABLISHED\n"
	for _, input := range []string{tuple + old, unrelated + tuple + old, unrelated + tuple + next, forwarded + tuple + old} {
		if states, ok := managedGatewayStates(input, proofs); !ok || len(states) != 1 || states[0].id != "0123456789abcdef" {
			t.Fatalf("authorized state parsed as %+v, valid=%v", states, ok)
		}
	}
	for _, input := range []string{
		tuple, tuple + strings.Replace(old, "198.51.100.14", "198.51.100.15", 1), strings.Replace(tuple, "43202", "43204", 1) + old,
		strings.Replace(tuple, " <- ", " -> ", 1) + old, strings.Replace(tuple, "45001", "45001 (192.0.2.10:45001)", 1) + old,
		strings.Replace(tuple, "all tcp", "epair9a tcp", 1) + old, strings.ReplaceAll(old, "route-to", "reply-to") + tuple,
		forwarded, strings.Replace(forwarded, "origif: epair1a", "origif: epair9a", 1) + tuple + old,
		forwarded + tuple + next,
		tuple + strings.Replace(old, "origif: epair0a", "origif: epair9a", 1),
	} {
		if _, ok := managedGatewayStates(input, proofs); ok {
			t.Fatalf("unproved state interpreted as safe: %q", input)
		}
	}
}

func TestParsePFStateIPv6Port(t *testing.T) {
	if parsed := parsePFStateHost("2001:db8:100::42[42125]"); parsed != netip.MustParseAddrPort("[2001:db8:100::42]:42125") {
		t.Fatalf("unexpected PF IPv6 endpoint %v", parsed)
	}
}

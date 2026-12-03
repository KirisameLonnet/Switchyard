package opnsense

import (
	"net/netip"
	"slices"
	"testing"

	"switchyard/internal/domain"
)

func TestDnsmasqPFUnboundForwarding(t *testing.T) {
	const active = `route.test. IN forward +i 192.0.2.1@53053 2001:db8::1@53053
wrong-port.test. IN forward 192.0.2.1
wrong-address.test. IN forward 192.0.2.2@53053
wrong-mix.test. IN forward 192.0.2.1@53053 192.0.2.2@53053
shadow.test. IN forward 192.0.2.1@53053
child.shadow.test. IN forward 192.0.2.2@53053
child.route.test. IN forward 192.0.2.1@53053
. IN forward 192.0.2.3
`
	listeners := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}
	suffixes := []string{"route.test", "missing.test", "wrong-port.test", "wrong-address.test", "wrong-mix.test", "shadow.test"}
	missing := unboundForwardingFailure(active, suffixes, listeners, 53053)
	if !slices.Equal(missing, suffixes[1:]) {
		t.Fatalf("wrong set of unverified suffixes: %v", missing)
	}
	if suffix, ok := domain.ResolverForwardingMissingSuffixes(missing.Code()); !ok || suffix != "missing.test,wrong-port.test,wrong-address.test,wrong-mix.test,shadow.test" {
		t.Fatalf("wrong diagnostic: %q, valid: %v", suffix, ok)
	}
	if got := unboundForwardingFailure(active, suffixes[:1], listeners, 53053); len(got) != 0 {
		t.Fatalf("valid forwarding rejected: %v", got)
	}
}

package opnsense

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestFIB0TableRequiresOneExactSelectedRoute(t *testing.T) {
	const output = `{"statistics":{"route-information":{"route-table":{"rt-family":[{"rt-entry":[
		{"destination":"default","gateway":"198.51.100.2","flags":"UG","interface-name":"other"},
		{"destination":"192.0.2.0/24","gateway":"198.51.100.1","flags":"UGS","interface-name":"epair0a"}
	]}]}}}}`
	table, err := parseFIBTable(output)
	if err != nil {
		t.Fatal(err)
	}
	target := netip.MustParseAddr("192.0.2.42")
	selected := fibRoute{device: "epair0a", prefix: netip.MustParsePrefix("192.0.2.0/24"), gateway: netip.MustParseAddr("198.51.100.1")}
	if !matchFIBTable(table, target, selected) {
		t.Fatal("unique longest route did not match")
	}
	for _, replacement := range []fibRouteEntry{
		{Destination: "192.0.2.42", Gateway: "198.51.100.1", Flags: "UGHS", Device: "epair0a"},
		{Destination: "192.0.2.0/24", Gateway: "198.51.100.2", Flags: "UGS", Device: "epair0a"},
	} {
		if matchFIBTable(append(slices.Clone(table), replacement), target, selected) {
			t.Fatalf("host lookup ignored a different or multipath FIB entry: %+v", replacement)
		}
	}
	table[1].Group = []byte("1")
	if matchFIBTable(table, target, selected) {
		t.Fatal("host lookup accepted a grouped next hop")
	}
}

func TestParseFIB0ReturnRoute(t *testing.T) {
	const route = `route to: 2001:db8:1::a
destination: 2001:db8:1::
mask: ffff:ffff:ffff:ffff::
gateway: fe80::1%vtnet1
fib: 0
interface: vtnet1
flags: <UP,GATEWAY,DONE,STATIC>
`
	target := netip.MustParseAddr("2001:db8:1::a")
	got, err := parseFIBRoute(route, target)
	if err != nil || got.device != "vtnet1" || got.prefix != netip.MustParsePrefix("2001:db8:1::/64") ||
		got.gateway != netip.MustParseAddr("fe80::1") {
		t.Fatalf("unexpected selection %+v: %v", got, err)
	}
	connected := fibRoute{device: "vtnet1", prefix: netip.MustParsePrefix("fe80::/64")}
	if _, err := returnRouteObservation(target, got, connected); err != nil {
		t.Fatal(err)
	}
	wrongDevice := connected
	wrongDevice.device = "vtnet2"
	recursive := connected
	recursive.gateway = netip.MustParseAddr("fe80::2")
	for _, neighbor := range []fibRoute{wrongDevice, recursive} {
		if _, err := returnRouteObservation(target, got, neighbor); err == nil {
			t.Fatalf("invalid gateway resolution accepted: %+v", neighbor)
		}
	}
	for _, change := range []struct{ from, to string }{
		{"fib: 0", "fib: 1"}, {"fe80::1%vtnet1", "fe80::1%vtnet2"}, {"UP,", ""},
		{"STATIC", "REJECT"}, {"STATIC", "BLACKHOLE"}, {"STATIC", "MULTIPATH"},
		{"2001:db8:1::\n", "2001:db8:1::1\n"}, {"ffff:ffff:ffff:ffff::", "ffff:ff00:ffff::"},
		{"gateway:", "unknown:"}, {"fib: 0", "fib: 0\nfib: 0"}, {"mask:", "unknown:"},
	} {
		if _, err := parseFIBRoute(strings.Replace(route, change.from, change.to, 1), target); err == nil {
			t.Errorf("unprovable FIB accepted after replacing %q with %q", change.from, change.to)
		}
	}
}

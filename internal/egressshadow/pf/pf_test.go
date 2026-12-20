package pf

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

const ifconfigText = `vtnet0: flags=1008843<UP> metric 0 mtu 1500
	description: WAN
	inet 192.0.2.88 netmask 0xffffff00 broadcast 192.0.2.255
	groups: egress
bridge0: flags=1008843<UP> metric 0 mtu 1500
	inet 10.20.10.1 netmask 0xffffff00 broadcast 10.20.10.255
	groups: bridge lan
wg0: flags=10080c1<UP> metric 0 mtu 1420
	inet 10.20.0.18 netmask 0xffffff00
	groups: wg
lo0: flags=1008049<UP> metric 0 mtu 16384
	inet 127.0.0.1 netmask 0xff000000
	groups: lo
`

const routesText = `Routing tables

Internet:
Destination        Gateway            Flags         Netif Expire
default            192.0.2.1          UGS          vtnet0
10.20.0/24         link#3             U               wg0
10.20.10.0/24      link#12            U           bridge0
10.20.10.50        10.20.10.10        UGHS        bridge0
10.20.20.0/24      10.20.0.1          UGS             wg0
10.20.30.0/24      10.20.0.1          UGSB            wg0
127.0.0.1          link#6             UH              lo0
`

func snapshot(t *testing.T, rules string, tables map[string]string) *Snapshot {
	t.Helper()
	routes, err := ParseRoutes(routesText)
	if err != nil {
		t.Fatal(err)
	}
	s := &Snapshot{Rules: ParseRules(rules), Routes: routes, Ifaces: ParseInterfaces(ifconfigText),
		Tables: map[string]*Table{}, TableErrors: map[string]string{}}
	for name, text := range tables {
		s.Tables[name] = ParseTable(text)
	}
	return s
}

func observe(s *Snapshot, device, src, dst string) (Result, error) {
	return s.Observe(Probe{Device: device, Source: netip.MustParseAddr(src), Destination: netip.MustParseAddr(dst)})
}

func mustEgress(t *testing.T, s *Snapshot, device, dst, egress, gateway string) Result {
	t.Helper()
	res, err := observe(s, device, sourceOn(device), dst)
	if err != nil || res.Egress != egress || res.Gateway != gateway {
		t.Fatalf("%s -> %s: got %+v err %v, want %s via %q", device, dst, res, err, egress, gateway)
	}
	return res
}

func mustUnknown(t *testing.T, s *Snapshot, device, dst, reason string) {
	t.Helper()
	res, err := observe(s, device, sourceOn(device), dst)
	if err == nil || !errors.Is(err, ErrPF) || !strings.Contains(err.Error(), reason) {
		t.Fatalf("%s -> %s: want unknown containing %q, got %+v err %v", device, dst, reason, res, err)
	}
}

const base = `block drop in log quick on ! bridge0 inet from 10.20.10.0/24 to any
block drop in log quick inet from <blocked> to any
pass in quick on bridge0 inet from (bridge0:network) to <direct> flags S/SA keep state label "a"
pass in quick on bridge0 route-to (wg0 10.20.0.1) inet from (bridge0:network) to <remote> flags S/SA keep state label "b"
pass in quick on bridge0 route-to (bridge0 10.20.10.10) inet all flags S/SA keep state (sloppy) label "c" tag PROXY
pass in quick on wg0 inet from any to any flags S/SA keep state
`

var baseTables = map[string]string{
	"direct":  "   198.51.100.0/24\n",
	"remote":  "   203.0.113.0/24\n",
	"blocked": "   192.0.2.77\n",
}

func TestRouteToTableAndFallthrough(t *testing.T) {
	s := snapshot(t, base, baseTables)
	// direct table: no route-to, so the routing table decides (default via vtnet0)
	res := mustEgress(t, s, "bridge0", "198.51.100.5", "vtnet0", "192.0.2.1")
	if res.Via != "route" || res.Rule != 3 {
		t.Fatalf("direct flow %+v", res)
	}
	// remote table: PF route-to wins over the routing table
	res = mustEgress(t, s, "bridge0", "203.0.113.5", "wg0", "10.20.0.1")
	if res.Via != "route-to" || res.Rule != 4 {
		t.Fatalf("remote flow %+v", res)
	}
	// anything else hits the catch-all route-to rule
	mustEgress(t, s, "bridge0", "93.184.216.34", "bridge0", "10.20.10.10")
	// ingress without a route-to rule: routing table
	mustEgress(t, s, "wg0", "10.20.20.5", "wg0", "10.20.0.1")
}

func TestQuickStopsAndLastMatchWins(t *testing.T) {
	// Non-quick rules: the last match decides, a later quick rule ends the walk.
	rules := `pass in on bridge0 route-to (wg0 10.20.0.1) inet from any to 198.51.100.0/24 keep state
pass in on bridge0 inet from any to 198.51.100.0/25 keep state
pass in quick on bridge0 route-to (vtnet0 192.0.2.1) inet from any to 203.0.113.0/24 keep state
pass in on bridge0 route-to (wg0 10.20.0.1) inet from any to 203.0.113.0/24 keep state
`
	s := snapshot(t, rules, nil)
	// 198.51.100.5 matches both: the last one has no route-to, so the routing table decides.
	res := mustEgress(t, s, "bridge0", "198.51.100.5", "vtnet0", "192.0.2.1")
	if res.Via != "route" {
		t.Fatalf("%+v", res)
	}
	// 198.51.100.200 only matches the first
	mustEgress(t, s, "bridge0", "198.51.100.200", "wg0", "10.20.0.1")
	// quick rule before the later non-quick one wins
	res = mustEgress(t, s, "bridge0", "203.0.113.9", "vtnet0", "192.0.2.1")
	if res.Via != "route-to" || res.Rule != 3 {
		t.Fatalf("%+v", res)
	}
}

func TestNegatedMatches(t *testing.T) {
	rules := `pass out route-to (vtnet0 192.0.2.1) inet from (vtnet0) to ! (vtnet0:network) keep state
pass in quick on ! wg0 route-to (wg0 10.20.0.1) inet from any to ! 198.51.100.0/24 keep state
pass in quick inet from any to 198.51.100.0/24 keep state
`
	s := snapshot(t, rules, nil)
	// out rule is not evaluated for a forwarded flow; the ingress is not wg0 and dst is outside 198.51.100.0/24
	mustEgress(t, s, "bridge0", "203.0.113.5", "wg0", "10.20.0.1")
	// inside the negated prefix the second rule does not match, the third does
	mustEgress(t, s, "bridge0", "198.51.100.5", "vtnet0", "192.0.2.1")
	// on wg0 the interface negation fails the second rule, the third rule decides
	mustEgress(t, s, "wg0", "203.0.113.5", "vtnet0", "192.0.2.1")
}

func TestInterfaceGroupsAndSelf(t *testing.T) {
	rules := `pass in quick on lan route-to (wg0 10.20.0.1) inet from any to 203.0.113.0/24 keep state
block drop in quick inet from any to (self)
pass in quick inet all keep state
`
	s := snapshot(t, rules, nil)
	mustEgress(t, s, "bridge0", "203.0.113.5", "wg0", "10.20.0.1") // lan is a group of bridge0
	mustEgress(t, s, "wg0", "203.0.113.5", "vtnet0", "192.0.2.1")  // not in the group
	mustUnknown(t, s, "wg0", "10.20.10.1", "blocks")               // (self) resolves from ifconfig
}

func TestUnknownCases(t *testing.T) {
	cases := []struct {
		name, rules, reason string
		tables              map[string]string
	}{
		{"anchor", "anchor \"x\" all\npass in quick inet all keep state\n", "anchor", nil},
		{"unmodelled token", "pass in quick inet from any to any keep state foo-bar\n", "unmodeled token", nil},
		{"pool", "pass in quick on bridge0 route-to { (wg0 10.20.0.1) (vtnet0 192.0.2.1) } round-robin inet all keep state\n", "route-to pool", nil},
		{"gateway table", "pass in quick on bridge0 route-to (wg0 <gw>) inet all keep state\n", "route-to gateway", nil},
		{"tagged", "pass in quick on bridge0 route-to (wg0 10.20.0.1) inet all tagged PROXY keep state\npass in quick inet all keep state\n", "tagged PROXY", nil},
		{"protocol restricted differs", "pass in quick on bridge0 route-to (wg0 10.20.0.1) inet proto udp all keep state\npass in quick inet all keep state\n", "proto udp", nil},
		{"port restricted differs", "pass in quick on bridge0 route-to (wg0 10.20.0.1) inet proto tcp from any to any port = 443 keep state\npass in quick inet all keep state\n", "port", nil},
		{"stateless pass", "pass in quick on bridge0 route-to (wg0 10.20.0.1) inet all no state\n", "without keep state", nil},
		{"match rule route-to", "match in on bridge0 route-to (wg0 10.20.0.1) inet all\npass in quick inet all keep state\n", "match rule", nil},
		{"missing table", "pass in quick on bridge0 route-to (wg0 10.20.0.1) inet from any to <gone> keep state\npass in quick inet all keep state\n", "table gone was not read", nil},
		{"truncated table", "pass in quick on bridge0 route-to (wg0 10.20.0.1) inet from any to <big> keep state\npass in quick inet all keep state\n", "holds 1 of 99", map[string]string{"big": "count=99\n198.51.100.1\n"}},
		{"address list", "pass in quick on bridge0 route-to (wg0 10.20.0.1) inet from any to { 1.1.1.1 } keep state\n", "address list", nil},
		{"blocked", "block drop in quick on bridge0 inet all\n", "blocks", nil},
		{"unknown interface", "pass in quick on tun9 route-to (wg0 10.20.0.1) inet all keep state\npass in quick inet all keep state\n", "tun9", nil},
		{"blackhole route", "pass in quick inet all keep state\n", "blackhole or reject", nil},
		{"local destination", "pass in quick inet all keep state\n", "local address", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dst := "203.0.113.5"
			switch c.name {
			case "blackhole route":
				dst = "10.20.30.4"
			case "local destination":
				dst = "127.0.0.1"
			}
			s := snapshot(t, c.rules, c.tables)
			mustUnknown(t, s, "bridge0", dst, c.reason)
		})
	}
}

func TestPartialConditionWithSameOutcomeIsProven(t *testing.T) {
	// The restricted rule picks the same egress the fall-through does.
	rules := `pass in quick on bridge0 route-to (wg0 10.20.0.1) inet proto tcp from any to any port = 443 keep state
pass in quick on bridge0 route-to (wg0 10.20.0.1) inet all keep state
`
	mustEgress(t, snapshot(t, rules, nil), "bridge0", "203.0.113.5", "wg0", "10.20.0.1")
}

func TestPortZeroRulesCannotMatch(t *testing.T) {
	rules := `block drop in log quick inet proto tcp from any port = 0 to any
block drop in log quick inet proto udp from any to any port = 0
pass in quick on bridge0 route-to (wg0 10.20.0.1) inet all keep state
`
	mustEgress(t, snapshot(t, rules, nil), "bridge0", "203.0.113.5", "wg0", "10.20.0.1")
}

func TestNonModelledRulesThatCannotMatchDoNotPoison(t *testing.T) {
	// An anchor or an unreadable table only matters when it could match this flow.
	rules := `anchor "x" in on wg0 all
pass in quick on bridge0 inet from 10.99.0.0/24 to <gone> keep state
block drop in quick on bridge0 inet6 all
scrub in all fragment reassemble
pass in quick on bridge0 route-to (wg0 10.20.0.1) inet all keep state
`
	mustEgress(t, snapshot(t, rules, nil), "bridge0", "203.0.113.5", "wg0", "10.20.0.1")
}

func TestNoRuleMatchPassesToRouting(t *testing.T) {
	mustEgress(t, snapshot(t, "", nil), "bridge0", "203.0.113.5", "vtnet0", "192.0.2.1")
}

func TestRoutesAmbiguity(t *testing.T) {
	routes, err := ParseRoutes("Internet:\ndefault 192.0.2.1 UGS vtnet0\ndefault 10.20.0.1 UGS wg0\n")
	if err != nil {
		t.Fatal(err)
	}
	s := &Snapshot{Routes: routes}
	if _, err := observe(s, "bridge0", "10.20.10.9", "203.0.113.5"); err == nil || !strings.Contains(err.Error(), "equal-length") {
		t.Fatalf("two equal default routes must be unknown: %v", err)
	}
	if _, err := ParseRoutes("Internet:\nbroken line\n"); err == nil {
		t.Fatal("unreadable route line accepted")
	}
	if _, err := ParseRoutes("Internet:\n10.20 10.20.0.1 UGS wg0\n"); err == nil {
		t.Fatal("ambiguous abbreviated destination accepted")
	}
}

func TestParseTable(t *testing.T) {
	tab := ParseTable("count=3\n   10.0.0.0/8\n   !10.1.0.0/16\n   2001:db8::/32\n")
	if !tab.Complete {
		t.Fatal("complete table reported truncated")
	}
	if m, _ := tab.has(netip.MustParseAddr("10.2.0.1")); !m {
		t.Fatal("covered address not a member")
	}
	if m, _ := tab.has(netip.MustParseAddr("10.1.0.1")); m {
		t.Fatal("negated entry still matched")
	}
	cut := ParseTable("count=9\n10.0.0.0/8\n")
	if m, maybe := cut.has(netip.MustParseAddr("10.2.0.1")); !m || maybe {
		t.Fatal("hit in a truncated table is still a member")
	}
	if _, maybe := cut.has(netip.MustParseAddr("11.0.0.1")); !maybe {
		t.Fatal("miss in a truncated table must be unproven")
	}
	if ParseTable("count=0\n").Complete != true || ParseTable("garbage\n").Complete {
		t.Fatal("completeness")
	}
}

type fakeRunner struct{ calls [][]string }

func (f *fakeRunner) run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	switch name + " " + strings.Join(args, " ") {
	case "pfctl -sr":
		return []byte(base), nil
	case "netstat -rn -f inet":
		return []byte(routesText), nil
	case "ifconfig -a":
		return []byte(ifconfigText), nil
	case "pfctl -t direct -T show":
		return []byte(baseTables["direct"]), nil
	case "pfctl -t remote -T show":
		return []byte(baseTables["remote"]), nil
	}
	return nil, errors.New("unreadable")
}

func TestCollectReadsOnlyAndRecordsTableFailures(t *testing.T) {
	f := &fakeRunner{}
	s, err := Collect(context.Background(), f.run)
	if err != nil {
		t.Fatal(err)
	}
	for _, call := range f.calls {
		if !readOnly(call[0], call[1:]) {
			t.Fatalf("collection issued a non read-only command %v", call)
		}
	}
	// "blocked" failed to read: only flows that reach its rule are unknown.
	if _, ok := s.TableErrors["blocked"]; !ok {
		t.Fatalf("table failure not recorded: %+v", s.TableErrors)
	}
	mustUnknown(t, s, "bridge0", "203.0.113.5", "blocked")
}

func TestReadOnlyAllowList(t *testing.T) {
	for _, bad := range [][]string{
		{"pfctl", "-f", "/etc/pf.conf"}, {"pfctl", "-sr", "-F", "all"}, {"pfctl", "-t", "x;rm", "-T", "show"},
		{"pfctl", "-t", "x", "-T", "flush"}, {"route", "add", "default", "1.1.1.1"}, {"ifconfig", "wg0", "down"},
		{"netstat", "-rn"},
	} {
		if readOnly(bad[0], bad[1:]) {
			t.Fatalf("%v allowed", bad)
		}
		if _, err := ExecRunner(context.Background(), bad[0], bad[1:]...); err == nil {
			t.Fatalf("%v executed", bad)
		}
	}
	for _, ok := range [][]string{{"pfctl", "-sr"}, {"pfctl", "-t", "A_b-1.x", "-T", "show"}, {"netstat", "-rn", "-f", "inet"}, {"ifconfig", "-a"}} {
		if !readOnly(ok[0], ok[1:]) {
			t.Fatalf("%v refused", ok)
		}
	}
}

func TestParseVerboseRulesIgnoresCounters(t *testing.T) {
	rules := ParseRules("pass in quick inet all keep state\n  [ Evaluations: 1 Packets: 2 ]\n  [ Inserted: uid 0 ]\n")
	if len(rules) != 1 {
		t.Fatalf("%d rules", len(rules))
	}
}

func TestDownstreamTransparentOPNsenseShadowEvaluation(t *testing.T) {
	downstreamIfconfig := `vtnet0: flags=1008843<UP> metric 0 mtu 1500
	description: WAN
	inet 192.168.1.10 netmask 0xffffff00 broadcast 192.168.1.255
	groups: egress wan
vtnet1: flags=1008843<UP> metric 0 mtu 1500
	description: LAN
	inet 192.168.10.1 netmask 0xffffff00 broadcast 192.168.10.255
	groups: lan
lo0: flags=1008049<UP> metric 0 mtu 16384
	inet 127.0.0.1 netmask 0xff000000
	groups: lo
`
	downstreamRoutes := `Routing tables

Internet:
Destination        Gateway            Flags         Netif Expire
default            192.168.1.1        UGS          vtnet0
127.0.0.1          link#3             UH              lo0
192.168.1.0/24     link#1             U            vtnet0
192.168.10.0/24    link#2             U            vtnet1
`
	routes, err := ParseRoutes(downstreamRoutes)
	if err != nil {
		t.Fatal(err)
	}
	makeSnap := func(rules string) *Snapshot {
		return &Snapshot{
			Rules:       ParseRules(rules),
			Routes:      routes,
			Ifaces:      ParseInterfaces(downstreamIfconfig),
			Tables:      map[string]*Table{},
			TableErrors: map[string]string{},
		}
	}

	// Unmanaged transparent L3 forwarding: no route-to and no WireGuard,
	// so traffic falls through to the default gateway on vtnet0 -> 192.168.1.1.
	transparent := makeSnap("pass in quick on vtnet1 inet from 192.168.10.0/24 to any flags S/SA keep state\n")
	res, err := observe(transparent, "vtnet1", "192.168.10.50", "203.0.113.20")
	if err != nil || res.Egress != "vtnet0" || res.Gateway != "192.168.1.1" || res.Via != "route" {
		t.Fatalf("transparent forwarding got %+v err %v, want vtnet0 via 192.168.1.1 (route)", res, err)
	}

	// Managed CIDR route-to + explicit block rule.
	managed := makeSnap(
		"block drop in quick on vtnet1 inet from 192.168.10.0/24 to 198.51.100.0/24 label \"blk\"\n" +
			"pass in quick on vtnet1 route-to (vtnet0 192.168.1.1) inet from 192.168.10.0/24 to 203.0.113.0/24 flags S/SA keep state label \"rt\"\n" +
			"pass in quick on vtnet1 inet from 192.168.10.0/24 to any flags S/SA keep state\n",
	)
	res, err = observe(managed, "vtnet1", "192.168.10.50", "203.0.113.20")
	if err != nil || res.Egress != "vtnet0" || res.Gateway != "192.168.1.1" || res.Via != "route-to" {
		t.Fatalf("managed CIDR route-to got %+v err %v, want vtnet0 via 192.168.1.1 (route-to)", res, err)
	}
	if res, err = observe(managed, "vtnet1", "192.168.10.50", "198.51.100.9"); err == nil || !strings.Contains(err.Error(), "blocks") {
		t.Fatalf("managed CIDR block got %+v err %v, want block error", res, err)
	}
}

// sourceOn returns a host address that lives on the device's own network, so
// the antispoof-style block rules of a real ruleset do not fire.
func sourceOn(device string) string {
	if device == "wg0" {
		return "10.20.0.9"
	}
	return "10.20.10.9"
}

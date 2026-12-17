package offline

import (
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/takeoverbundle"
)

const sampleRules = `0:	from all lookup local
94:	from all fwmark 0xca13 lookup 203
95:	from all fwmark 0xca13 unreachable
96:	from all lookup 204
97:	from all lookup 205
200:	from 10.0.0.5 lookup 201
300:	from all iif br-guest uidrange 1000-2000 lookup 202
32766:	from all lookup main
32767:	from all lookup default
`

const sampleRoutes = `default via 198.18.0.1 dev tun2 proto bird metric 32
10.0.0.0/24 dev br-lan proto kernel scope link src 10.0.0.1
1.0.1.0/24 via 198.18.0.5 dev pppoe-wan proto bird metric 32
default dev tun4 table 203 scope link
9.9.9.0/24 dev tun4 table 204 scope link
blackhole 8.8.8.0/24 table 205
default dev tun9 table 201 scope link
local 10.0.0.1 dev br-lan table local proto kernel scope host src 10.0.0.1
`

const sampleNFT = `{"nftables":[{"rule":{"family":"inet","table":"fw4","chain":"mangle_prerouting","expr":[
{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"br-claude"}},
{"mangle":{"key":{"meta":{"key":"mark"}},"value":51731}}]}},
{"rule":{"family":"inet","table":"fw4","chain":"x","expr":[
{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"br-expr"}},
{"mangle":{"key":{"meta":{"key":"mark"}},"value":{"|":[{"&":[{"meta":{"key":"mark"}},255]},256]}}}]}}]}`

func snapshot(t *testing.T, rules, routes, nft string) *Snapshot {
	t.Helper()
	parsedRules, err := ParseRules(rules)
	if err != nil {
		t.Fatal(err)
	}
	parsedRoutes, err := ParseRoutes(routes)
	if err != nil {
		t.Fatal(err)
	}
	return &Snapshot{Rules: parsedRules, Tables: parsedRoutes, NFT: []byte(nft)}
}

func identity(name string) (string, bool) { return name, name != "" }

func probe(device, src, dst string) Probe {
	return Probe{Device: device, Source: netip.MustParseAddr(src), Destination: netip.MustParseAddr(dst)}
}

func TestObserveFollowsMarkRuleAndMainTable(t *testing.T) {
	s := snapshot(t, sampleRules, sampleRoutes, sampleNFT)
	// Unmarked flow: rule 96 finds no covering route in 204 for 1.0.1.9 (only 8.8.8.0/24), 205 is
	// blackhole only for 8.8.8.0/24, so the main default decides.
	got, err := s.Observe(probe("br-lan", "10.0.0.9", "1.0.1.9"), identity)
	if err != nil || got.NativeName != "pppoe-wan" {
		t.Fatalf("got %+v err %v", got, err)
	}
	got, err = s.Observe(probe("br-lan", "10.0.0.9", "93.184.216.34"), identity)
	if err != nil || got.NativeName != "tun2" || got.Mark != 0 {
		t.Fatalf("default flow %+v err %v", got, err)
	}
	// Marked flow goes through table 203.
	got, err = s.Observe(probe("br-claude", "10.0.0.9", "93.184.216.34"), identity)
	if err != nil || got.NativeName != "tun4" || got.Mark != 51731 || got.Table != 203 {
		t.Fatalf("marked flow %+v err %v", got, err)
	}
	// A live route in table 204 wins before the blackhole guard in 205.
	got, err = s.Observe(probe("br-lan", "10.0.0.9", "9.9.9.9"), identity)
	if err != nil || got.NativeName != "tun4" || got.Table != 204 {
		t.Fatalf("live route %+v err %v", got, err)
	}
	// Source rule 200 precedes main: table 201.
	got, err = s.Observe(probe("br-lan", "10.0.0.5", "93.184.216.34"), identity)
	if err != nil || got.NativeName != "tun9" {
		t.Fatalf("source rule %+v err %v", got, err)
	}
}

func TestObserveRefusesToGuess(t *testing.T) {
	s := snapshot(t, sampleRules, sampleRoutes, sampleNFT)
	for name, p := range map[string]Probe{
		"blackhole terminal":     probe("br-lan", "10.0.0.9", "8.8.8.8"),
		"unsupported selector":   probe("br-guest", "10.0.0.9", "93.184.216.34"),
		"mark set by expression": probe("br-expr", "10.0.0.9", "93.184.216.34"),
	} {
		if _, err := s.Observe(p, identity); err == nil {
			t.Errorf("%s: expected an error, got a proven egress", name)
		}
	}
	if _, err := s.Observe(probe("br-lan", "10.0.0.9", "1.0.1.9"), func(string) (string, bool) { return "", false }); err == nil {
		t.Error("unknown egress name must be an error")
	}
	empty := &Snapshot{Rules: s.Rules, Tables: s.Tables}
	if _, err := empty.Observe(probe("br-lan", "10.0.0.9", "1.0.1.9"), identity); err == nil {
		t.Error("missing nft ruleset must be an error")
	}
}

func TestSuppressPrefixLengthAndMultipath(t *testing.T) {
	rules := "0: from all lookup main suppress_prefixlength 0\n100: from all lookup 100\n32767: from all lookup default\n"
	routes := "default dev eth0 metric 10\n9.9.9.0/24 dev eth1 table 100\n" +
		"default metric 5 \n\tnexthop via 10.1.1.1 dev ethA weight 1\n\tnexthop via 10.1.1.2 dev ethB weight 1\n"
	s := snapshot(t, rules, routes, `{"nftables":[]}`)
	got, err := s.Observe(probe("lan", "10.0.0.2", "9.9.9.9"), identity)
	if err != nil || got.NativeName != "eth1" {
		t.Fatalf("suppress_prefixlength 0 must skip the main default and use table 100: %+v %v", got, err)
	}
	// 7.7.7.7 only has the main default routes, which suppress_prefixlength drops, then the
	// table 100 lookup misses; the default table is empty, so nothing is proven.
	if _, err := s.Observe(probe("lan", "10.0.0.2", "7.7.7.7"), identity); err == nil {
		t.Fatal("no usable route must be an error")
	}
	multi := snapshot(t, "32766: from all lookup main\n", routes, `{"nftables":[]}`)
	if _, err := multi.Observe(probe("lan", "10.0.0.2", "7.7.7.7"), identity); err == nil || !strings.Contains(err.Error(), "multipath") {
		// metric 5 multipath beats metric 10 default
		t.Fatalf("multipath across devices must be reported, got %v", err)
	}
}

func TestFromBundleNeedsLinuxFiles(t *testing.T) {
	if _, err := FromBundle(&takeoverbundle.Bundle{Base: "b", Files: map[string][]byte{"MANIFEST.txt": []byte("role=opnsense\n")}}); err == nil {
		t.Fatal("opnsense bundle must not be replayed")
	}
	b := &takeoverbundle.Bundle{Base: "b", Files: map[string][]byte{"MANIFEST.txt": []byte("role=wrtdorm\n"),
		"ip/rule4.txt": []byte(sampleRules), "ip/route4-all.txt": []byte(sampleRoutes), "nft/ruleset.json": []byte(sampleNFT)}}
	s, err := FromBundle(b)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.Observe(probe("br-lan", "10.0.0.9", "93.184.216.34"), identity); err != nil || got.NativeName != "tun2" {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestNamedRoutingTablesResolveByName(t *testing.T) {
	rules := "0:\tfrom all lookup local\n90:\tfrom 10.0.0.7 lookup lan_full_tunnel\n91:\tfrom 10.0.0.7 unreachable\n32766:\tfrom all lookup main\n"
	routes := "default dev tun2 scope link\ndefault dev tun7 table lan_full_tunnel scope link\n"
	s := snapshot(t, rules, routes, `{"nftables":[]}`)
	got, err := s.Observe(probe("br-lan", "10.0.0.7", "93.184.216.34"), identity)
	if err != nil || got.NativeName != "tun7" {
		t.Fatalf("named table %+v err %v", got, err)
	}
	if got.Table < namedTableBase {
		t.Fatalf("named table id %d is not in the synthesised range", got.Table)
	}
	bad, err := ParseRules("10:\tfrom all lookup bad$name\n")
	if err != nil || len(bad) != 1 || bad[0].Unsupported == "" {
		t.Fatalf("malformed table name not marked unsupported: %+v err %v", bad, err)
	}
}

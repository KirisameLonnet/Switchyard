package takeoverbundle

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func syntheticWRTDormBundle(withDownstreamRoute bool) *Bundle {
	downstream := ""
	if withDownstreamRoute {
		downstream = "192.168.10.0/24 via 192.168.1.10 dev br-lan proto static\n"
	}
	return &Bundle{
		Base:    "swy-export-wrtdorm-redacted-20261220T000000Z",
		ModTime: time.Unix(100, 0).UTC(),
		Files: map[string][]byte{
			"MANIFEST.txt": []byte("role=wrtdorm state-unchanged=yes\n"),
			"ip/addr4.txt": []byte(
				"2: br-lan: <BROADCAST,MULTICAST,UP>\n" +
					"    inet 192.168.1.1/24 brd 192.168.1.255 scope global br-lan\n" +
					"3: wg0: <POINTOPOINT,NOARP,UP>\n" +
					"    inet 10.0.0.1/24 scope global wg0\n",
			),
			"ip/rule4.txt": []byte(
				"0:\tfrom all lookup local\n" +
					"90:\tfrom 192.168.1.42 lookup 201\n" +
					"94:\tfrom all fwmark 0xca13 lookup 203\n" +
					"96:\tfrom all lookup 204\n" +
					"32766:\tfrom all lookup main\n",
			),
			"ip/route4-all.txt": []byte(
				"default via 198.18.0.1 dev tun1 proto bird metric 32\n" +
					"192.168.1.0/24 dev br-lan proto kernel scope link src 192.168.1.1\n" +
					"10.0.0.0/24 dev wg0 proto kernel scope link src 10.0.0.1\n" +
					downstream +
					"1.0.1.0/24 via 198.18.0.5 dev pppoe-wan proto bird metric 32\n" +
					"default dev tun2 table 201 scope link\n" +
					"default dev tun4 table 203 scope link\n" +
					"198.51.100.0/24 dev tun4 table 204 scope link\n",
			),
			"nft/ruleset.json": []byte(`{"nftables":[]}`),
		},
	}
}

func syntheticOPNsenseTwoNodeBundle() *Bundle {
	return &Bundle{
		Base:    "swy-export-opnsense-redacted-20261220T000000Z",
		ModTime: time.Unix(100, 0).UTC(),
		Files: map[string][]byte{
			"MANIFEST.txt":      []byte("role=opnsense state-unchanged=yes\n"),
			"wg/interfaces.txt": []byte(""),
			"pf/nat.txt":        []byte("no nat on vtnet0 inet from 192.168.10.0/24 to any\n"),
			"pf/rules.txt":      []byte("pass in quick on vtnet1 inet from 192.168.10.0/24 to any keep state\n"),
			"net/netstat-route4.txt": []byte(
				"Routing tables\n\nInternet:\nDestination Gateway Flags Netif Expire\n" +
					"default 192.168.1.1 UGS vtnet0\n" +
					"192.168.1.0/24 link#1 U vtnet0\n" +
					"192.168.10.0/24 link#2 U vtnet1\n",
			),
			"net/ifconfig.txt": []byte(
				"vtnet0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n" +
					"\tinet 192.168.1.10 netmask 0xffffff00 broadcast 192.168.1.255\n" +
					"vtnet1: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n" +
					"\tinet 192.168.10.1 netmask 0xffffff00 broadcast 192.168.10.255\n",
			),
		},
	}
}

func syntheticOPNsenseFourNodeBundle() *Bundle {
	return &Bundle{
		Base:    "swy-export-opnsense-redacted-20261220T000000Z",
		ModTime: time.Unix(100, 0).UTC(),
		Files: map[string][]byte{
			"MANIFEST.txt":      []byte("role=opnsense state-unchanged=yes\n"),
			"wg/interfaces.txt": []byte("wg_dorm\n"),
			"pf/nat.txt":        []byte("nat on vtnet0 inet from 10.30.0.0/24 to any -> (vtnet0)\n"),
			"pf/rules.txt": []byte(
				"pass in quick on vtnet1 route-to (wg_dorm 10.20.0.1) inet from (vtnet1:network) to <whitelist> flags S/SA keep state\n" +
					"pass in quick on vtnet1 route-to (vtnet1 10.30.0.110) inet from (vtnet1:network) to any flags S/SA keep state\n",
			),
			"pf/tables/whitelist.txt": []byte("count=1\n198.51.100.0/24\n"),
			"net/netstat-route4.txt": []byte(
				"Routing tables\n\nInternet:\nDestination Gateway Flags Netif Expire\n" +
					"default 192.0.2.1 UGS vtnet0\n" +
					"10.30.0.0/24 link#2 U vtnet1\n",
			),
			"net/ifconfig.txt": []byte(
				"vtnet0: flags=8843 mtu 1500\n\tinet 192.0.2.10 netmask 0xffffff00 broadcast 192.0.2.255\n" +
					"vtnet1: flags=8843 mtu 1500\n\tinet 10.30.0.1 netmask 0xffffff00 broadcast 10.30.0.255\n",
			),
		},
	}
}

func syntheticLXC110Bundle() *Bundle {
	return &Bundle{
		Base:    "swy-export-linux-exit-redacted-20261220T000000Z",
		ModTime: time.Unix(100, 0).UTC(),
		Files: map[string][]byte{
			"MANIFEST.txt": []byte("role=linux-exit state-unchanged=yes\n"),
			"ip/addr4.txt": []byte(
				"2: eth0: <BROADCAST,MULTICAST,UP>\n" +
					"    inet 10.30.0.110/24 scope global eth0\n",
			),
			"ip/rule4.txt": []byte("0: from all lookup local\n32766: from all lookup main\n"),
			"ip/route4-all.txt": []byte(
				"default via 198.18.1.1 dev tun0 metric 32\n" +
					"10.30.0.0/24 dev eth0 proto kernel scope link src 10.30.0.110\n",
			),
			"nft/ruleset.json": []byte(`{"nftables":[]}`),
		},
	}
}

func syntheticCT120Bundle() *Bundle {
	return &Bundle{
		Base:    "swy-export-ct120-redacted-20261220T000000Z",
		ModTime: time.Unix(100, 0).UTC(),
		Files: map[string][]byte{
			"MANIFEST.txt": []byte("role=ct120 state-unchanged=yes\n"),
			"ip/addr4.txt": []byte(
				"2: eth0: <BROADCAST,MULTICAST,UP>\n" +
					"    inet 10.30.0.120/24 scope global eth0\n" +
					"3: wg0: <POINTOPOINT,UP>\n" +
					"    inet 10.40.0.1/24 scope global wg0\n",
			),
			"ip/rule4.txt": []byte("0: from all lookup local\n32766: from all lookup main\n"),
			"ip/route4-all.txt": []byte(
				"default via 10.30.0.1 dev eth0\n" +
					"10.30.0.0/24 dev eth0 proto kernel scope link src 10.30.0.120\n" +
					"10.40.0.0/24 dev wg0 proto kernel scope link src 10.40.0.1\n",
			),
			"nft/ruleset.json": []byte(`{"nftables":[]}`),
		},
	}
}

func assertValidIntentSnapshot(t *testing.T, tenant string, data []byte, expectedSHA string) {
	t.Helper()
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	if digest != expectedSHA {
		t.Fatalf("digest mismatch: got %s want %s", digest, expectedSHA)
	}
	snap := domain.Snapshot{
		Kind:    domain.SnapshotIntent,
		Version: "migration-test-v1",
		Digest:  digest,
		Content: data,
	}
	analysis, err := compiler.AnalyzeIntentSnapshot(tenant, snap)
	if err != nil {
		t.Fatalf("AnalyzeIntentSnapshot rejected generated intent: %v\njson:\n%s", err, string(data))
	}
	if analysis.SchemaVersion != IntentSchemaVersion {
		t.Fatalf("unexpected schemaVersion %q", analysis.SchemaVersion)
	}
}

func TestBuildMigrationTwoNodeValidIntentAndReturnRoute(t *testing.T) {
	opts := MigrationOptions{
		Topology: TopologyAuto,
		TenantID: "lonnet",
		Bundles: map[string]*Bundle{
			"wrtdorm":  syntheticWRTDormBundle(true),
			"opnsense": syntheticOPNsenseTwoNodeBundle(),
		},
	}
	plan, err := BuildMigration(opts)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Topology != TopologyTwoNode {
		t.Fatalf("topology=%s, want two-node", plan.Topology)
	}
	if !plan.Scope.Valid() {
		t.Fatalf("scope invalid: %+v", plan.Scope)
	}
	assertValidIntentSnapshot(t, "lonnet", plan.IntentJSON, plan.IntentSHA256)

	foundInternal := false
	for _, p := range plan.InternalDestinations {
		if p == "192.168.10.0/24" {
			foundInternal = true
		}
	}
	if !foundInternal {
		t.Fatalf("192.168.10.0/24 missing from InternalDestinations: %v", plan.InternalDestinations)
	}
	foundReturn := false
	for _, rr := range plan.ReturnRoutes {
		if rr.Node == "wrtdorm" && rr.Prefix == "192.168.10.0/24" && rr.Via == "192.168.1.10" && rr.Device == "br-lan" {
			foundReturn = true
		}
	}
	if !foundReturn {
		t.Fatalf("missing downstream return route via 192.168.1.10: %+v", plan.ReturnRoutes)
	}

	// Verify EvaluateIntent matches expected routing rules.
	cases := []struct {
		src, dst, want string
	}{
		{"192.168.1.100", "192.168.10.50", "br-lan"},
		{"192.168.1.42", "203.0.113.1", "tun2"},
		{"192.168.1.100", "198.51.100.5", "tun4"},
		{"192.168.1.100", "1.0.1.9", "pppoe-wan"},
		{"192.168.1.100", "203.0.113.1", "tun1"},
		{"192.168.10.100", "203.0.113.1", "tun1"},
	}
	for _, tc := range cases {
		got, ruleID, ok := EvaluateIntent(plan.Intent, netip.MustParseAddr(tc.src), netip.MustParseAddr(tc.dst))
		if !ok || got != tc.want {
			t.Errorf("%s -> %s: got (%q, %q, %t), want %q", tc.src, tc.dst, got, ruleID, ok, tc.want)
		}
	}

	// Check fwmark rule note is preserved honestly.
	hasFWMarkNote := false
	for _, n := range plan.Notes {
		if strings.Contains(n, "fwmark") && strings.Contains(n, "203") {
			hasFWMarkNote = true
		}
	}
	if !hasFWMarkNote {
		t.Errorf("expected note explaining fwmark rule table 203, got %v", plan.Notes)
	}

	// Determinism check.
	plan2, err := BuildMigration(opts)
	if err != nil {
		t.Fatal(err)
	}
	if plan2.IntentSHA256 != plan.IntentSHA256 {
		t.Fatalf("non-deterministic intent hash: %s vs %s", plan.IntentSHA256, plan2.IntentSHA256)
	}
}

func TestBuildMigrationFourNodeValidIntent(t *testing.T) {
	plan, err := BuildMigration(MigrationOptions{
		Topology: TopologyAuto,
		TenantID: "lonnet",
		Bundles: map[string]*Bundle{
			"wrtdorm":  syntheticWRTDormBundle(false),
			"opnsense": syntheticOPNsenseFourNodeBundle(),
			"lxc110":   syntheticLXC110Bundle(),
			"ct120":    syntheticCT120Bundle(),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Topology != TopologyFourNode {
		t.Fatalf("topology=%s, want four-node", plan.Topology)
	}
	assertValidIntentSnapshot(t, "lonnet", plan.IntentJSON, plan.IntentSHA256)
	if len(plan.Nodes) != 4 {
		t.Fatalf("expected 4 nodes, got %d", len(plan.Nodes))
	}
	for _, node := range []string{"wrtdorm", "opnsense", "lxc110", "ct120"} {
		if _, ok := plan.ShadowConfigs[node]; !ok {
			t.Fatalf("missing shadow config for %s", node)
		}
	}
	if len(plan.ReturnRoutes) == 0 || plan.ReturnRoutes[0].Node != "lxc110" {
		t.Fatalf("expected lxc110 symmetric return route, got %+v", plan.ReturnRoutes)
	}
	// Verify opnsense shadow config captured route-to whitelist table.
	opnCfg := plan.ShadowConfigs["opnsense"]
	if len(opnCfg.Classes) < 2 {
		t.Fatalf("expected opnsense default + whitelist classes, got %+v", opnCfg.Classes)
	}
}

func TestBuildMigrationPartialTwoNodeOnlyOPNsense(t *testing.T) {
	plan, err := BuildMigration(MigrationOptions{
		Topology: TopologyAuto,
		TenantID: "lonnet",
		Bundles: map[string]*Bundle{
			"opnsense": syntheticOPNsenseTwoNodeBundle(),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Topology != TopologyTwoNode {
		t.Fatalf("topology=%s, want two-node", plan.Topology)
	}
	assertValidIntentSnapshot(t, "lonnet", plan.IntentJSON, plan.IntentSHA256)
	if len(plan.Warnings) == 0 || !strings.Contains(strings.Join(plan.Warnings, ";"), "wrtdorm") {
		t.Fatalf("expected warning about missing wrtdorm bundle, got %v", plan.Warnings)
	}
	if !containsString(plan.InternalDestinations, "192.168.10.0/24") {
		t.Fatalf("192.168.10.0/24 missing: %v", plan.InternalDestinations)
	}
}

func TestBuildMigrationRejectsInvalidInputs(t *testing.T) {
	if _, err := BuildMigration(MigrationOptions{}); err == nil {
		t.Fatal("expected error for empty bundles")
	}
	if _, err := BuildMigration(MigrationOptions{
		Topology: "invalid",
		Bundles:  map[string]*Bundle{"opnsense": syntheticOPNsenseTwoNodeBundle()},
	}); err == nil {
		t.Fatal("expected error for invalid topology")
	}
	if _, err := BuildMigration(MigrationOptions{
		DownstreamSubnet: "bad-cidr",
		Bundles:          map[string]*Bundle{"opnsense": syntheticOPNsenseTwoNodeBundle()},
	}); err == nil {
		t.Fatal("expected error for invalid downstream subnet")
	}
	if _, err := BuildMigration(MigrationOptions{
		DownstreamNextHop: "not-an-ip",
		Bundles:           map[string]*Bundle{"opnsense": syntheticOPNsenseTwoNodeBundle()},
	}); err == nil {
		t.Fatal("expected error for invalid downstream next-hop")
	}
}

func TestDedupeNonOverlappingPrefixesKeepsDownstreamExplicit(t *testing.T) {
	got := dedupeNonOverlappingPrefixes([]netip.Prefix{
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("192.168.10.0/24"),
		netip.MustParsePrefix("192.168.10.0/24"),
	})
	if len(got) != 1 || got[0].String() != "192.168.10.0/24" {
		t.Fatalf("expected [192.168.10.0/24], got %v", got)
	}
}

func TestBuildMigrationOPNsensePrefersLANBridgeOverTransit(t *testing.T) {
	b := &Bundle{
		Base:    "swy-export-opnsense-redacted-20261220T000000Z",
		ModTime: time.Unix(100, 0).UTC(),
		Files: map[string][]byte{
			"MANIFEST.txt":      []byte("role=opnsense state-unchanged=yes\n"),
			"wg/interfaces.txt": []byte(""),
			"pf/rules.txt":      []byte("pass in quick on bridge0 inet all flags S/SA keep state\n"),
			"net/netstat-route4.txt": []byte(
				"Internet:\ndefault 192.168.1.1 UGS vtnet0\n" +
					"10.10.10.0/30 link#5 U vtnet2\n" +
					"192.168.10.0/24 link#10 U bridge0\n",
			),
			"net/ifconfig.txt": []byte(
				"vtnet0: flags=8843 mtu 1500\n\tdescription: WAN (wan)\n\tinet 192.168.1.10 netmask 0xffffff00 broadcast 192.168.1.255\n" +
					"vtnet2: flags=8843 mtu 1500\n\tdescription: TRANSIT (opt7)\n\tinet 10.10.10.1 netmask 0xfffffffc broadcast 10.10.10.3\n" +
					"bridge0: flags=8843 mtu 1500\n\tdescription: LAN_BR (lan)\n\tinet 192.168.10.1 netmask 0xffffff00 broadcast 192.168.10.255\n",
			),
		},
	}
	plan, err := BuildMigration(MigrationOptions{
		Topology: TopologyTwoNode,
		TenantID: "lonnet",
		Bundles:  map[string]*Bundle{"opnsense": b},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertValidIntentSnapshot(t, "lonnet", plan.IntentJSON, plan.IntentSHA256)
	cfg := plan.ShadowConfigs["opnsense"]
	if len(cfg.Classes) != 1 || cfg.Classes[0].Device != "bridge0" || cfg.Classes[0].Candidate != "vtnet0" {
		t.Fatalf("expected opnsense shadow class on bridge0 -> vtnet0, got %+v", cfg.Classes)
	}
}

func TestBuildMigrationWRTDormWGInterfaceGuardTableAndUnhealthyTunnel(t *testing.T) {
	wrt := &Bundle{
		Base:    "swy-export-wrtdorm-redacted-20261220T000000Z",
		ModTime: time.Unix(100, 0).UTC(),
		Files: map[string][]byte{
			"MANIFEST.txt":      []byte("role=wrtdorm state-unchanged=yes\n"),
			"wg/interfaces.txt": []byte("wg0 peerlink0\n"),
			"ip/addr4.txt": []byte(
				"2: br-lan: <BROADCAST,MULTICAST,UP>\n" +
					"    inet 192.168.1.1/24 brd 192.168.1.255 scope global br-lan\n" +
					"3: peerlink0: <POINTOPOINT,NOARP,UP>\n" +
					"    inet 10.200.0.2/24 scope global peerlink0\n" +
					"4: wg0: <POINTOPOINT,NOARP,UP>\n" +
					"    inet 10.0.0.1/24 scope global wg0\n",
			),
			"ip/rule4.txt": []byte(
				"0:\tfrom all lookup local\n" +
					"94:\tfrom all fwmark 0xca13 lookup 203\n" +
					"95:\tfrom all fwmark 0xca13 unreachable\n" +
					"96:\tfrom all lookup 204\n" +
					"97:\tfrom all lookup 205\n" +
					"32766:\tfrom all lookup main\n",
			),
			"ip/route4-all.txt": []byte(
				"default dev tun1 proto bird metric 32\n" +
					"192.168.1.0/24 dev br-lan proto kernel scope link src 192.168.1.1\n" +
					"192.168.10.0/24 via 192.168.1.10 dev br-lan\n" +
					"10.0.0.0/24 dev wg0 proto kernel scope link src 10.0.0.1\n" +
					"10.200.0.0/24 dev peerlink0 proto kernel scope link src 10.200.0.2\n" +
					"default dev tun4 table 203 scope link\n" +
					"198.51.100.0/24 dev tun4 table 204 scope link\n" +
					"blackhole 198.51.100.0/24 table 205 proto bird metric 32\n",
			),
			"ctl/tun-controller-state.json": []byte(
				`{"health":{"tun1":{"ok":true,"ip":"198.18.0.1"},"tun3":{"ok":false,"error":"timeout 198.18.9.9"}}}`,
			),
			"nft/ruleset.json": []byte(`{"nftables":[]}`),
		},
	}
	plan, err := BuildMigration(MigrationOptions{
		Topology: TopologyTwoNode,
		TenantID: "lonnet",
		Bundles: map[string]*Bundle{
			"wrtdorm":  wrt,
			"opnsense": syntheticOPNsenseTwoNodeBundle(),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertValidIntentSnapshot(t, "lonnet", plan.IntentJSON, plan.IntentSHA256)

	// peerlink0 must not pollute wrtdorm LANSubnets, yet remains in InternalDestinations.
	wrtNode := plan.Nodes[0]
	if len(wrtNode.LANSubnets) != 1 || wrtNode.LANSubnets[0] != "192.168.1.0/24" {
		t.Fatalf("expected only br-lan subnet in LANSubnets, got %v", wrtNode.LANSubnets)
	}
	if !containsString(plan.InternalDestinations, "10.200.0.0/24") {
		t.Fatalf("expected WG interface subnet 10.200.0.0/24 in InternalDestinations, got %v", plan.InternalDestinations)
	}
	if !containsString(wrtNode.PolicyTables, "205") {
		t.Fatalf("expected non-unicast guard table 205 in PolicyTables, got %v", wrtNode.PolicyTables)
	}

	// wgDevice should remain wg0 deterministically even when peerlink0 appears earlier.
	foundWG0 := false
	for _, c := range plan.ShadowConfigs["wrtdorm"].Classes {
		if c.Device == "wg0" {
			foundWG0 = true
		}
	}
	if !foundWG0 {
		t.Fatalf("expected wg0 shadow class, got %+v", plan.ShadowConfigs["wrtdorm"].Classes)
	}

	joinedNotes := strings.Join(plan.Notes, "\n")
	for _, want := range []string{
		"pref=95 (0xca13 -> unreachable)",
		"pref=97 (table 205) contains 1 non-unicast fail-closed guard routes",
		"tunnel tun3 reported unhealthy (ok=false)",
	} {
		if !strings.Contains(joinedNotes, want) {
			t.Errorf("expected note containing %q, got:\n%s", want, joinedNotes)
		}
	}
	if strings.Contains(joinedNotes, "198.18.9.9") {
		t.Errorf("unhealthy tunnel note leaked raw error text/IP:\n%s", joinedNotes)
	}
}

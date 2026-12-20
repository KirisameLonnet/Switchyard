package compiler

import (
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestOpenWrtPerClientPolicyKeepsProtocolAndScopeSemantics(t *testing.T) {
	prefix := netip.MustParsePrefix
	block := domain.Action{Kind: domain.ActionBlock}
	model := OpenWrtPolicyModel{NodeID: "node", NamespaceID: "root", OwnerTenant: "tenant", Distribution: "ImmortalWrt", SystemVersion: "24.10.4", Target: "x86/64", NFTVersion: "1.1.1",
		Lease: domain.OpenWrtForwardLease{LeaseID: "roles", NetworkInterface: "lan"}, ForwardingBaseDigest: strings.Repeat("a", 64), ClassifierBaseDigest: strings.Repeat("b", 64),
		Sources: []domain.LinuxForwardBlock{{SubjectID: "domestic", Interface: "eth2", Source: prefix("10.64.10.11/32")}, {SubjectID: "global", Interface: "wg_clients", Source: prefix("10.66.10.11/32")}},
		Scope:   &domain.LinuxBlockScope{SchemaVersion: domain.LinuxBlockScopeVersion, InternetDestinations: []netip.Prefix{prefix("0.0.0.0/0")}, InternalDestinations: []netip.Prefix{prefix("10.0.0.0/8"), prefix("172.16.0.0/12"), prefix("192.168.0.0/16")}, ManagementDestinations: []netip.Prefix{prefix("192.0.2.2/32")}},
		Egresses: []OpenWrtPolicyEgress{{ID: "direct", LeaseID: "wan", Interface: "eth1", Gateway: netip.MustParseAddr("192.0.2.1"), Mark: 0x10000, Mask: 0xff0000, Table: 10001, LookupPriority: 80, TerminalPriority: 81, MaxPacketBytes: 1380},
			{ID: "proxy", LeaseID: "proxy", Interface: "tun0", Gateway: netip.MustParseAddr("172.19.0.2"), Mark: 0x20000, Mask: 0xff0000, Table: 10002, LookupPriority: 82, TerminalPriority: 83, MaxPacketBytes: 1380}}}
	policy := domain.Policy{Default: &block, Rules: []domain.Rule{
		{ID: "domestic", Order: 1, Match: domain.Match{Sources: []netip.Prefix{prefix("10.64.10.11/32")}, Destinations: []netip.Prefix{prefix("203.0.113.10/32")}}, Action: domain.Action{Kind: domain.ActionRoute, Egress: "direct"}},
		{ID: "global", Order: 2, Match: domain.Match{Sources: []netip.Prefix{prefix("10.66.10.11/32")}}, Action: domain.Action{Kind: domain.ActionRoute, Egress: "proxy"}},
	}}
	program, err := CompileOpenWrtPolicyProgram("tenant", policy, model)
	if err != nil {
		t.Fatal(err)
	}
	selected := func(ingress, source, destination string, protocol uint8) string {
		src, dst := netip.MustParseAddr(source), netip.MustParseAddr(destination)
		for _, route := range program.Routing.Routes {
			if route.Ingress == ingress && route.Source == src && route.Destination.Compare(dst) <= 0 && route.LastDestination().Compare(dst) >= 0 && (route.IPProtocol == nil || *route.IPProtocol == protocol) && (route.Transport == nil || route.Transport.Protocol == protocol) {
				return route.EgressID
			}
		}
		return ""
	}
	for _, protocol := range []uint8{1, 6, 17, 47, 58, 132} {
		if selected("wg_clients", "10.66.10.11", "203.0.113.20", protocol) != "proxy" || selected("eth2", "10.64.10.11", "203.0.113.10", protocol) != "direct" || selected("eth2", "10.64.10.11", "203.0.113.20", protocol) != "" {
			t.Fatalf("client policy changed for protocol %d", protocol)
		}
	}
	for _, destination := range []string{"10.64.20.11", "192.0.2.2", "127.0.0.1", "224.0.0.1"} {
		if selected("wg_clients", "10.66.10.11", destination, 6) != "" {
			t.Fatalf("non-forwarded or excluded address entered a managed route: %s", destination)
		}
	}
	if _, err := RenderOpenWrtPolicy(program); err != nil {
		t.Fatal(err)
	}
	// Reusing a mark or table for a different exit would make selection ambiguous.
	model.Egresses[1].Mark = model.Egresses[0].Mark
	if _, err := CompileOpenWrtPolicyProgram("tenant", policy, model); err == nil {
		t.Fatal("ambiguous native egress marks compiled")
	}
}

// TestOpenWrtLargePrefixListCompiles proves a policy with one large destination
// list compiles and renders through the real OpenWrt entry point, where the
// program carries no device-policy scope of its own.
func TestOpenWrtLargePrefixListCompiles(t *testing.T) {
	prefix := netip.MustParsePrefix
	direct := domain.Action{Kind: domain.ActionRoute, Egress: "direct"}
	model := OpenWrtPolicyModel{NodeID: "node", NamespaceID: "root", OwnerTenant: "tenant", Distribution: "ImmortalWrt", SystemVersion: "24.10.4", Target: "x86/64", NFTVersion: "1.1.1",
		Lease: domain.OpenWrtForwardLease{LeaseID: "roles", NetworkInterface: "lan"}, ForwardingBaseDigest: strings.Repeat("a", 64), ClassifierBaseDigest: strings.Repeat("b", 64),
		Sources:  []domain.LinuxForwardBlock{{SubjectID: "global", Interface: "wg_clients", Source: prefix("10.66.10.11/32")}},
		Scope:    &domain.LinuxBlockScope{SchemaVersion: domain.LinuxBlockScopeVersion, InternetDestinations: []netip.Prefix{prefix("0.0.0.0/0")}, InternalDestinations: []netip.Prefix{prefix("10.0.0.0/8"), prefix("172.16.0.0/12"), prefix("192.168.0.0/16")}, ManagementDestinations: []netip.Prefix{prefix("192.0.2.2/32")}},
		Egresses: []OpenWrtPolicyEgress{{ID: "direct", LeaseID: "wan", Interface: "eth1", Gateway: netip.MustParseAddr("192.0.2.1"), Mark: 0x10000, Mask: 0xff0000, Table: 100, LookupPriority: 80, TerminalPriority: 81, MaxPacketBytes: 1380}}}
	prefixes := make([]netip.Prefix, 0, 1000)
	for i := range 1000 {
		prefixes = append(prefixes, netip.PrefixFrom(netip.AddrFrom4([4]byte{11, byte(i / 128), byte((i % 128) * 2)}), 24))
	}
	policy := domain.Policy{Default: &direct, Rules: []domain.Rule{
		{ID: "chnroutes", Order: 1, Match: domain.Match{Destinations: prefixes}, Action: direct},
	}}
	program, err := CompileOpenWrtPolicyProgram("tenant", policy, model)
	if err != nil {
		t.Fatal(err)
	}
	if len(program.Routing.AddressSets) == 0 || !program.Routing.Ordered {
		t.Fatal("the large list did not compile to an ordered set")
	}
	if _, err := RenderOpenWrtPolicy(program); err != nil {
		t.Fatal(err)
	}
}

// TestOpenWrtOrderedPolicyDeviceRoutesSelectorAndCIDRSources proves the real
// router shape compiles cleanly: device routes (tun0..tun5, pppoe-wan), an
// ordered failover selector, CIDR subnet sources on br-lan and wg0, and
// interval sets for both small and large IP lists with no meta length filter.
func TestOpenWrtOrderedPolicyDeviceRoutesSelectorAndCIDRSources(t *testing.T) {
	prefix := netip.MustParsePrefix
	scope := domain.LinuxBlockScope{
		SchemaVersion:          domain.LinuxBlockScopeVersion,
		InternetDestinations:   []netip.Prefix{prefix("0.0.0.0/0")},
		InternalDestinations:   []netip.Prefix{prefix("10.0.0.0/8"), prefix("172.16.0.0/12"), prefix("192.168.0.0/16")},
		ManagementDestinations: []netip.Prefix{prefix("192.0.2.2/32")},
	}
	devEgress := func(id, iface string, slot uint32) OpenWrtPolicyEgress {
		return OpenWrtPolicyEgress{
			Family: domain.PathIPv4, ID: id, LeaseID: id, Interface: iface,
			Mark: slot << 16, Mask: 0xff0000, Table: 10000 + slot,
			LookupPriority: 80 + slot*2, TerminalPriority: 81 + slot*2, MaxPacketBytes: 1280,
		}
	}
	model := OpenWrtPolicyModel{
		NodeID: "node", NamespaceID: "root", OwnerTenant: "tenant",
		Distribution: "ImmortalWrt", SystemVersion: "24.10.4", Target: "x86/64", NFTVersion: "1.1.1",
		Lease:                domain.OpenWrtForwardLease{LeaseID: "roles", NetworkInterface: "lan"},
		ForwardingBaseDigest: strings.Repeat("a", 64), ClassifierBaseDigest: strings.Repeat("b", 64),
		Scope: &scope,
		Sources: []domain.LinuxForwardBlock{
			{SubjectID: "lan_home", Interface: "br-lan", Source: prefix("192.168.1.0/24")},
			{SubjectID: "lan_pve", Interface: "br-lan", Source: prefix("192.168.10.0/24")},
			{SubjectID: "wg_clients", Interface: "wg0", Source: prefix("10.0.0.0/24")},
		},
		Egresses: []OpenWrtPolicyEgress{
			devEgress("tun2", "tun2", 1),
			devEgress("tun1", "tun1", 2),
			devEgress("tun5", "tun5", 3),
			devEgress("tun3", "tun3", 4),
			devEgress("tun0", "tun0", 5),
			devEgress("direct", "pppoe-wan", 6),
		},
	}
	all := largePrefixList(1000)
	direct := domain.Action{Kind: domain.ActionRoute, Egress: "direct"}
	failover := domain.Action{Kind: domain.ActionRoute, Egress: "tun2", Alternatives: []string{"tun1", "tun5", "tun3", "tun0", "direct"}}
	policy := domain.Policy{Default: &failover, Rules: []domain.Rule{
		{ID: "steam", Order: 1, Match: domain.Match{Destinations: all[:51]}, Action: direct},
		{ID: "chnroutes", Order: 2, Match: domain.Match{Destinations: all[51:]}, Action: direct},
	}}
	program, err := CompileOpenWrtPolicyProgram("tenant", policy, model)
	if err != nil {
		t.Fatal(err)
	}
	if !program.Routing.Ordered || len(program.Routing.Selectors) != 1 || len(program.Routing.Selectors[0].Candidates) != 6 {
		t.Fatalf("expected ordered program with 1 selector of 6 candidates, got ordered=%v selectors=%d",
			program.Routing.Ordered, len(program.Routing.Selectors))
	}
	for _, c := range program.Routing.Selectors[0].Candidates {
		if !c.DeviceRoute {
			t.Fatalf("expected device-route candidate, got %+v", c)
		}
	}
	if len(program.Routing.AddressSets) < 2 {
		t.Fatalf("expected interval sets for both lists, got %d", len(program.Routing.AddressSets))
	}
	if err := ValidateOpenWrtPolicy(program); err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenWrtPolicyTransactions(program); err != nil {
		t.Fatal(err)
	}
	rendered, err := RenderOpenWrtPolicy(program)
	if err != nil {
		t.Fatal(err)
	}
	text := string(rendered)
	if !strings.Contains(text, "@sy_set_") || !strings.Contains(text, "goto swy_g_") || strings.Contains(text, "meta length") {
		t.Fatalf("unexpected rendered fw4 policy:\n%s", text[:min(len(text), 600)])
	}
}

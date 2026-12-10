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

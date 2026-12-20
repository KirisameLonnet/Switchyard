package compiler

import (
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestBuildOpenWrtPolicyCandidateCIDRAndRoutedReply(t *testing.T) {
	prefix := netip.MustParsePrefix
	addr := netip.MustParseAddr
	scope := domain.LinuxBlockScope{
		SchemaVersion:          domain.LinuxBlockScopeVersion,
		InternetDestinations:   []netip.Prefix{prefix("0.0.0.0/0")},
		InternalDestinations:   []netip.Prefix{prefix("10.0.0.0/8"), prefix("172.16.0.0/12"), prefix("192.168.0.0/16")},
		ManagementDestinations: []netip.Prefix{prefix("192.0.2.2/32")},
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
		},
		Egresses: []OpenWrtPolicyEgress{
			{Family: domain.PathIPv4, ID: "tun0", LeaseID: "tun0", Interface: "tun0", Mark: 0x10000, Mask: 0xff0000, Table: 10001, LookupPriority: 80, TerminalPriority: 81, MaxPacketBytes: 1280},
		},
	}
	all := largePrefixList(300)
	route := domain.Action{Kind: domain.ActionRoute, Egress: "tun0"}
	policy := domain.Policy{Default: &route, Rules: []domain.Rule{
		{ID: "bulk", Order: 1, Match: domain.Match{Destinations: all}, Action: route},
	}}
	program, err := CompileOpenWrtPolicyProgram("tenant", policy, model)
	if err != nil {
		t.Fatal(err)
	}
	sections := &domain.OpenWrtPathSections{Lookup: "lookup_tun0", Terminal: "term_tun0", Route: "route_tun0"}
	leases := []domain.OpenWrtPolicyRouteLease{
		{
			IngressNetwork: "lan",
			Path: domain.OpenWrtNativeRouteLease{
				Forward: model.Lease, EgressNetwork: "tun0", IPv4: sections,
				Reply: &domain.OpenWrtReplyPrefixes{IPv4: prefix("192.168.1.0/24")},
				Native: domain.NativeRouteLease{
					Device: 4, Inode: 5, Ingress: "br-lan", Egress: "tun0",
					Mark: 0x10000, Mask: 0xff0000, Table: 10001, LookupPriority: 80, TerminalPriority: 81,
					Packets: []domain.NativeRoutePacket{{Source: addr("192.168.1.50"), Destination: addr("203.0.113.10"), DeviceRoute: true}},
				},
			},
		},
		{
			IngressNetwork: "lan",
			Path: domain.OpenWrtNativeRouteLease{
				Forward: model.Lease, EgressNetwork: "tun0", IPv4: sections,
				Reply: &domain.OpenWrtReplyPrefixes{
					IPv4:              prefix("192.168.10.0/24"),
					IPv4Gateway:       addr("192.168.1.10"),
					IPv4GatewayPrefix: prefix("192.168.1.0/24"),
				},
				Native: domain.NativeRouteLease{
					Device: 4, Inode: 5, Ingress: "br-lan", Egress: "tun0",
					Mark: 0x10000, Mask: 0xff0000, Table: 10001, LookupPriority: 80, TerminalPriority: 81,
					Packets: []domain.NativeRoutePacket{{Source: addr("192.168.10.50"), Destination: addr("203.0.113.10"), DeviceRoute: true}},
				},
			},
		},
	}
	candidate, err := BuildOpenWrtPolicyCandidateUsingLeases(program, 4, 5, leases)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidate.Paths) != len(program.Routing.Routes) || len(candidate.Paths) == 0 {
		t.Fatalf("unexpected path count: %d vs %d", len(candidate.Paths), len(program.Routing.Routes))
	}
	var sawHome, sawPVE bool
	for i, route := range program.Routing.Routes {
		built := candidate.Paths[i].Path
		switch route.SubjectID {
		case "lan_home":
			sawHome = true
			if built.Reply.IPv4 != prefix("192.168.1.0/24") || built.Reply.IPv4Gateway.IsValid() || built.Native.Packets[0].Source != addr("192.168.1.50") {
				t.Fatalf("unexpected lan_home reply/sample: %+v", built)
			}
		case "lan_pve":
			sawPVE = true
			if built.Reply.IPv4 != prefix("192.168.10.0/24") || built.Reply.IPv4Gateway != addr("192.168.1.10") ||
				built.Reply.IPv4GatewayPrefix != prefix("192.168.1.0/24") || built.Native.Packets[0].Source != addr("192.168.10.50") {
				t.Fatalf("unexpected lan_pve reply/sample: %+v", built)
			}
		}
	}
	if !sawHome || !sawPVE {
		t.Fatalf("missing rebuilt subjects: home=%v pve=%v", sawHome, sawPVE)
	}

	// Missing gateway prefix pair must be rejected.
	bad := append([]domain.OpenWrtPolicyRouteLease(nil), leases...)
	bad[1].Path.Reply = &domain.OpenWrtReplyPrefixes{IPv4: prefix("192.168.10.0/24"), IPv4Gateway: addr("192.168.1.10")}
	if _, err := BuildOpenWrtPolicyCandidateUsingLeases(program, 4, 5, bad); err == nil {
		t.Fatal("accepted unpaired reply gateway without gateway prefix")
	}
}

package compiler

import (
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestOpenWrtDeviceDefaultsCompileBothFamiliesAndBindLeases(t *testing.T) {
	model := OpenWrtPolicyModel{NodeID: "node", NamespaceID: "root", OwnerTenant: "tenant", Distribution: "ImmortalWrt", SystemVersion: "24.10.4", Target: "x86/64", NFTVersion: "1.1.1",
		Lease: domain.OpenWrtForwardLease{LeaseID: "roles", NetworkInterface: "lan"}, ForwardingBaseDigest: strings.Repeat("a", 64), ClassifierBaseDigest: strings.Repeat("b", 64)}
	var paths []domain.OpenWrtPolicyRouteLease
	for i, family := range []domain.PathAddressFamily{domain.PathIPv4, domain.PathIPv6} {
		source := netip.MustParsePrefix("192.0.2.2/32")
		destination := netip.MustParseAddr("203.0.113.1")
		if i == 1 {
			source = netip.MustParsePrefix("2001:db8:1::2/128")
			destination = netip.MustParseAddr("2001:db8:9::1")
		}
		exit := OpenWrtPolicyEgress{ID: "proxy", LeaseID: "tun", Interface: "tun7", Family: family, Mark: 1 << 24, Mask: 0xff000000, Table: 100, LookupPriority: 80, TerminalPriority: 81, MaxPacketBytes: 1380}
		model.Egresses = append(model.Egresses, exit)
		model.Sources = append(model.Sources, domain.LinuxForwardBlock{SubjectID: "client", Interface: "br-lan", Source: source})
		sections := &domain.OpenWrtPathSections{Lookup: "lookup", Terminal: "stop", Route: "default"}
		if i == 1 {
			sections = &domain.OpenWrtPathSections{Lookup: "lookup6", Terminal: "stop6", Route: "default6"}
		}
		path := domain.OpenWrtNativeRouteLease{Forward: model.Lease, EgressNetwork: "tun_net", Reply: &domain.OpenWrtReplyPrefixes{}, Native: domain.NativeRouteLease{Device: 4, Inode: 5, Ingress: "br-lan", Egress: exit.Interface, Mark: exit.Mark, Mask: exit.Mask, Table: exit.Table, LookupPriority: exit.LookupPriority, TerminalPriority: exit.TerminalPriority, Packets: []domain.NativeRoutePacket{{Source: source.Addr(), Destination: destination, DeviceRoute: true}}}}
		if i == 0 {
			path.IPv4 = sections
			path.Reply.IPv4 = source
		} else {
			path.IPv6 = sections
			path.Reply.IPv6 = source
		}
		paths = append(paths, domain.OpenWrtPolicyRouteLease{IngressNetwork: "lan", Path: path})
	}
	policy := domain.Policy{Default: &domain.Action{Kind: domain.ActionRoute, Egress: "proxy"}}
	program, err := CompileOpenWrtPolicyProgram("tenant", policy, model)
	if err != nil {
		t.Fatal(err)
	}
	fragment, err := RenderOpenWrtPolicy(program)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(fragment), "rt ip nexthop") || strings.Contains(string(fragment), "rt ip6 nexthop") || !strings.Contains(string(fragment), `oifname "tun7" meta mark`) {
		t.Fatal("point-to-point route lacks device/mark guard or invents a gateway")
	}
	for _, route := range program.Routing.Routes {
		if !route.DeviceRoute || route.Gateway.IsValid() {
			t.Fatal("device route gained a gateway")
		}
	}
	candidate, err := BuildOpenWrtPolicyCandidateUsingLeases(program, 4, 5, paths)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range candidate.Paths {
		if !path.Path.Native.Packets[0].DeviceRoute {
			t.Fatal("native lease lost route type")
		}
	}
	model.Egresses[0].Family = ""
	if _, err := CompileOpenWrtPolicyProgram("tenant", policy, model); err == nil {
		t.Fatal("ambiguous missing gateway/family accepted")
	}
	paths[0].Path.Native.Packets[0].DeviceRoute = false
	if _, err := BuildOpenWrtPolicyCandidateUsingLeases(program, 4, 5, paths); err == nil {
		t.Fatal("missing gateway on ordinary lease accepted")
	}
}

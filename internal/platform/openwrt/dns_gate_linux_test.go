//go:build linux

package openwrt

import (
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func dnsGateProgramFixture(t *testing.T) (domain.OpenWrtPolicyProgram, domain.DNSGroupVersion) {
	t.Helper()
	binding, _, group := mosDNSFixture(t)
	source := netip.MustParsePrefix("192.0.2.2/32")
	gate := &domain.OpenWrtDNSGate{Listen: netip.MustParseAddrPort("127.0.0.1:5335"), Upstream: netip.MustParseAddrPort("127.0.0.1:5355"), ProtectedUpstream: netip.MustParseAddrPort("127.0.0.1:5356"), Forwarders: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
	dns := &domain.OpenWrtDNSPolicy{Scope: binding.Scope, IngressDevice: "br-lan", ResponseSequence: "answer", ClientNetworks: []netip.Prefix{source}, TimeoutSeconds: 180, Group: group,
		Gate: gate, Routes: []domain.LinuxDNSBinding{{SubjectID: "client", RuleID: "route", Group: group.Version}}}
	model := compiler.OpenWrtPolicyModel{NodeID: "router-a", NamespaceID: "root", OwnerTenant: "tenant-a", Distribution: "ImmortalWrt", SystemVersion: "24.10.4", Target: "x86/64", NFTVersion: "1.1.1",
		Lease: domain.OpenWrtForwardLease{LeaseID: "roles", NetworkInterface: "lan"}, ForwardingBaseDigest: strings.Repeat("a", 64), ClassifierBaseDigest: strings.Repeat("b", 64), DNS: dns,
		Sources:  []domain.LinuxForwardBlock{{SubjectID: "client", Source: source, Interface: "br-lan"}},
		Egresses: []compiler.OpenWrtPolicyEgress{{ID: "tunnel", LeaseID: "tunnel", Interface: "tun7", Family: domain.PathIPv4, Mark: 0x100, Mask: 0xf00, Table: 100, LookupPriority: 80, TerminalPriority: 81, MaxPacketBytes: 1380}}}
	policy := domain.Policy{Default: &domain.Action{Kind: domain.ActionBlock}, Rules: []domain.Rule{{ID: "route", Order: 1, Match: domain.Match{Destinations: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}}, Action: domain.Action{Kind: domain.ActionRoute, Egress: "tunnel"}}}}
	p, err := compiler.CompileOpenWrtPolicyProgram("tenant-a", policy, model)
	if err != nil {
		t.Fatal(err)
	}
	return p, group.Version
}

func TestDNSGateRequiresAddressCoverageAndUnknownSourceGuard(t *testing.T) {
	p, version := dnsGateProgramFixture(t)
	groups := []domain.DNSGroupVersion{version}
	if !dnsGateAddressesCovered(p, groups, []netip.Addr{netip.MustParseAddr("203.0.113.7")}) {
		t.Fatal("leased address rejected")
	}
	for _, address := range []string{"192.168.1.1", "198.51.100.7", "2001:db8::1"} {
		if dnsGateAddressesCovered(p, groups, []netip.Addr{netip.MustParseAddr(address)}) {
			t.Fatal("unleased answer admitted:", address)
		}
	}
	fragment, err := compiler.RenderOpenWrtPolicy(p)
	if err != nil {
		t.Fatal(err)
	}
	// A query forwarded by dnsmasq cannot prove which original client asked.
	// The destination guard has no source predicate, so unregistered sources
	// cannot fall through to a permissive native default for learned addresses.
	for _, key := range compiler.OpenWrtDNSGateGuards(p) {
		name, _ := compiler.OpenWrtDNSSetIdentity(key)
		family := "ip"
		if key.Family == domain.PathIPv6 {
			family = "ip6"
		}
		if !strings.Contains(string(fragment), family+" daddr @"+name+" counter drop") {
			t.Fatal("aggregate protection missing")
		}
	}
}

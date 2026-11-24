package compiler

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func pathWitnessFixture() domain.PathWitnessInput {
	trace := traceFixture()
	hops := func(direction domain.DirectionalPathInput) []domain.PathHopObservation {
		var observations []domain.PathHopObservation
		for i, selection := range direction.Selections {
			observations = append(observations, domain.PathHopObservation{
				Selection: selection, ReceivingInterfaceID: direction.States[i+1].IngressInterfaceID,
				Link: domain.PathLinkIP, SelectedPrefix: netip.MustParsePrefix("0.0.0.0/0"),
				Gateway: netip.MustParseAddr("192.0.2.1"), ConnectedPrefix: netip.MustParsePrefix("192.0.2.0/24"),
				OutgoingMTU: 1500, IncomingMTU: 1500,
			})
		}
		return observations
	}
	source, dest := netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("203.0.113.7")
	return domain.PathWitnessInput{
		Trace: trace, ForwardHops: hops(trace.Forward), ReturnHops: hops(trace.Return), IngressSourceRange: netip.MustParsePrefix("10.0.0.0/24"),
		PacketContexts: []domain.PathPacketContext{
			{ID: "p", Source: source, Destination: dest, Length: 1400},
			{ID: "post-nat", Source: dest, Destination: source, Length: 1200},
		},
	}
}

func TestPathWitnessChecksActualWireGuardAddresses(t *testing.T) {
	fixture := pathWitnessFixture()
	tunnel := &fixture.ForwardHops[0]
	tunnel.Link = domain.PathLinkWireGuard
	tunnel.Gateway, tunnel.ConnectedPrefix = netip.Addr{}, netip.Prefix{}
	tunnel.PeerOutboundAllowed = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	tunnel.PeerInboundAllowed = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}
	if trace, err := ValidatePathWitness(fixture); err != nil || trace.Forward.Status != domain.PathTraceArrived {
		t.Fatalf("verified direct tunnel route failed: %v", err)
	}
	tunnel.PeerInboundAllowed[0] = netip.MustParsePrefix("10.2.0.0/24")
	assertPathWitnessFailure(t, fixture, "WireGuard AllowedIPs")
	tunnel.PeerInboundAllowed[0] = netip.MustParsePrefix("10.0.0.0/24")
	tunnel.PeerOutboundAllowed[0] = netip.MustParsePrefix("198.51.100.0/24")
	assertPathWitnessFailure(t, fixture, "WireGuard AllowedIPs")
}

func TestPathWitnessMatchesNATLeaseOnBothDirections(t *testing.T) {
	fixture := pathWitnessFixture()
	fixture.Trace.Forward.States[2].PacketContextID = "outbound"
	fixture.Trace.Return.States[0].PacketContextID = "return-on-wire"
	fixture.Trace.Return.States[1].PacketContextID = "return-on-wire"
	fixture.Trace.Return.States[1].NodeID = "n2"
	fixture.ForwardHops[1].NATLeaseID = "nat-lease"
	fixture.ReturnHops[1].NATLeaseID = "nat-lease"
	fixture.NATLeases = []domain.PathNATLease{{ID: "nat-lease", TenantID: "tenant", NodeID: "n2"}}
	externalSource := netip.MustParseAddr("198.51.100.21")
	remote := fixture.PacketContexts[0].Destination
	fixture.PacketContexts = append(fixture.PacketContexts,
		domain.PathPacketContext{ID: "outbound", Source: externalSource, Destination: remote, Length: 1400},
		domain.PathPacketContext{ID: "return-on-wire", Source: remote, Destination: externalSource, Length: 1200})
	if _, err := ValidatePathWitness(fixture); err != nil {
		t.Fatalf("paired, leased translation failed: %v", err)
	}
	fixture.ReturnHops[1].NATLeaseID = "other-lease"
	assertPathWitnessFailure(t, fixture, "NAT lease")
	fixture.NATLeases = append(fixture.NATLeases, domain.PathNATLease{ID: "other-lease", TenantID: "tenant", NodeID: "n2"})
	assertPathWitnessFailure(t, fixture, "does not invert")
}

func TestPathWitnessRejectsUnusableForwarding(t *testing.T) {
	tests := []struct {
		name, reason string
		edit         func(*domain.PathWitnessInput)
	}{
		{"missing return route", "no-next-hop", func(f *domain.PathWitnessInput) { f.Trace.Return.Selections = f.Trace.Return.Selections[:1] }},
		{"route loop", "loop", func(f *domain.PathWitnessInput) { f.Trace.Forward.Selections[1].NextStateID = "a" }},
		{"wrong receiving interface", "disagrees", func(f *domain.PathWitnessInput) { f.ForwardHops[0].ReceivingInterfaceID = "another-interface" }},
		{"wrong source identity", "outside the ingress source range", func(f *domain.PathWitnessInput) {
			f.IngressSourceRange = netip.MustParsePrefix("10.1.0.0/24")
		}},
		{"unreachable gateway", "on-link next hop", func(f *domain.PathWitnessInput) { f.ForwardHops[0].Gateway = netip.MustParseAddr("192.0.3.1") }},
		{"missing return context", "missing packet context", func(f *domain.PathWitnessInput) { f.PacketContexts = f.PacketContexts[:1] }},
		{"MTU lower than packet length", "MTU is insufficient", func(f *domain.PathWitnessInput) { f.ForwardHops[0].IncomingMTU = 1399 }},
		{"unknown link", "unknown link", func(f *domain.PathWitnessInput) { f.ReturnHops[0].Link = "unknown" }},
		{"unrelated return packet", "does not invert", func(f *domain.PathWitnessInput) { f.PacketContexts[1].Destination = netip.MustParseAddr("10.0.0.3") }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fixture := pathWitnessFixture()
			tc.edit(&fixture)
			assertPathWitnessFailure(t, fixture, tc.reason)
		})
	}
}

func TestIPv6PathWitnessRequiresReturnAndMinimumMTU(t *testing.T) {
	fixture := pathWitnessFixture()
	fixture.Trace.Family = domain.PathIPv6
	for _, direction := range []domain.DirectionalPathInput{fixture.Trace.Forward, fixture.Trace.Return} {
		for i := range direction.States {
			direction.States[i].Family = domain.PathIPv6
		}
	}
	source, dest := netip.MustParseAddr("2001:db8:1::2"), netip.MustParseAddr("2001:db8:2::3")
	fixture.IngressSourceRange = netip.MustParsePrefix("2001:db8:1::/64")
	fixture.PacketContexts[0].Source, fixture.PacketContexts[0].Destination = source, dest
	fixture.PacketContexts[1].Source, fixture.PacketContexts[1].Destination = dest, source
	for _, direction := range [][]domain.PathHopObservation{fixture.ForwardHops, fixture.ReturnHops} {
		for i := range direction {
			direction[i].SelectedPrefix = netip.MustParsePrefix("::/0")
			direction[i].Gateway = netip.MustParseAddr("fe80::1")
			direction[i].ConnectedPrefix = netip.MustParsePrefix("fe80::/64")
		}
	}
	if _, err := ValidatePathWitness(fixture); err != nil {
		t.Fatal(err)
	}
	fixture.ReturnHops[0].IncomingMTU = 1279
	assertPathWitnessFailure(t, fixture, "MTU is insufficient")
	fixture.ReturnHops[0].IncomingMTU = 1280
	fixture.Trace.Return.Selections = nil
	assertPathWitnessFailure(t, fixture, "no-next-hop")
}

func assertPathWitnessFailure(t *testing.T, fixture domain.PathWitnessInput, reason string) {
	t.Helper()
	trace, err := ValidatePathWitness(fixture)
	if !errors.Is(err, ErrUnverifiedPath) || !strings.Contains(err.Error(), reason) || trace.TenantID != "" {
		t.Fatalf("wanted failure %q and no path result, got %v", reason, err)
	}
}

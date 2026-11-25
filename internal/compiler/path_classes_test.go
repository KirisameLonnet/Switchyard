package compiler

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func classWitnessFixture() (PacketClass, domain.PathWitnessInput, PathClassObservations) {
	path := pathWitnessFixture()
	address := netip.MustParseAddr
	class := PacketClass{
		Source:      AddressClass{First: address("10.0.0.0"), Last: address("10.0.0.15")},
		Destination: AddressClass{First: address("203.0.113.0"), Last: address("203.0.113.31")},
		Protocols:   []uint16{6, 17}, Ports: &domain.PortRange{First: 443, Last: 445},
	}
	regions := func(packets PacketClass, direction domain.DirectionalPathInput) []PathSelectionRegion {
		result := make([]PathSelectionRegion, 0, len(direction.Selections))
		for _, selection := range direction.Selections {
			result = append(result, PathSelectionRegion{Packets: packets, Selection: selection})
		}
		return result
	}
	return class, path, PathClassObservations{Forward: regions(class, path.Trace.Forward), Return: regions(reverseClass(class), path.Trace.Return)}
}

func TestClassPathChecksEverySelectionAndAllowedIPRange(t *testing.T) {
	class, witness, observations := classWitnessFixture()
	first := &witness.ForwardHops[0]
	first.Link = domain.PathLinkWireGuard
	first.Gateway, first.ConnectedPrefix = netip.Addr{}, netip.Prefix{}
	prefix := netip.MustParsePrefix
	first.PeerOutboundAllowed = []netip.Prefix{prefix("203.0.113.16/28"), prefix("203.0.113.0/28")}
	first.PeerInboundAllowed = []netip.Prefix{prefix("10.0.0.0/28")}
	trace, err := ValidateClassPathWitness(class, witness, observations)
	if err != nil || trace.Forward.Status != domain.PathTraceArrived || trace.Return.Status != domain.PathTraceArrived {
		t.Fatalf("complete dual-direction range failed: %+v %v", trace, err)
	}
	// The old single-packet proof still succeeds, while the full class
	// includes destination addresses the peer cannot carry.
	first.PeerOutboundAllowed = first.PeerOutboundAllowed[1:]
	if _, err := ValidatePathWitness(witness); err != nil {
		t.Fatal(err)
	}
	assertClassPathFailure(t, class, witness, observations, "AllowedIPs")
	first.PeerOutboundAllowed = []netip.Prefix{prefix("203.0.113.0/27")}
	witness.ForwardHops[1].SelectedPrefix = prefix("203.0.113.0/28")
	assertClassPathFailure(t, class, witness, observations, "route prefix")
}

func TestClassPathRejectsMissingOrConflictingRegions(t *testing.T) {
	for _, name := range []string{"different route for one destination", "port hole on return", "no second-hop evidence", "different NAT for one source"} {
		t.Run(name, func(t *testing.T) {
			class, witness, observations := classWitnessFixture()
			switch name {
			case "different route for one destination":
				overlap := observations.Forward[1]
				overlap.Packets.Destination.First = overlap.Packets.Destination.Last
				overlap.Selection.RouteID = "more-specific"
				observations.Forward = append(observations.Forward, overlap)
			case "port hole on return":
				observations.Return[1].Packets.Ports = &domain.PortRange{First: 1, Last: 65535}
			case "no second-hop evidence":
				observations.Forward = observations.Forward[:1]
			case "different NAT for one source":
				overlap := observations.Forward[1]
				overlap.Packets.Source.First = overlap.Packets.Source.Last
				overlap.Translation = AddressTranslation{LeaseID: "nat", Source: netip.MustParseAddr("198.51.100.3")}
				observations.Forward = append(observations.Forward, overlap)
			}
			assertClassPathFailure(t, class, witness, observations, "unambiguously select the whole packet class")
		})
	}
}

func TestClassPathCombinesPartialRegionsWithoutLosingCrossProductHoles(t *testing.T) {
	class, witness, observations := classWitnessFixture()
	address := netip.MustParseAddr
	sources := []AddressClass{
		{First: class.Source.First, Last: address("10.0.0.7")},
		{First: address("10.0.0.8"), Last: class.Source.Last},
	}
	destinations := []AddressClass{
		{First: class.Destination.First, Last: address("203.0.113.15")},
		{First: address("203.0.113.16"), Last: class.Destination.Last},
	}
	ports := []*domain.PortRange{{First: 443, Last: 443}, {First: 444, Last: 445}}
	var regions []PathSelectionRegion
	first := observations.Forward[0]
	for _, source := range sources {
		for _, destination := range destinations {
			for _, protocol := range class.Protocols {
				for _, port := range ports {
					regions = append(regions, PathSelectionRegion{Packets: PacketClass{
						Source: source, Destination: destination, Protocols: []uint16{protocol}, Ports: port,
					}, Selection: first.Selection})
				}
			}
		}
	}
	observations.Forward = append(observations.Forward[1:], regions...)
	if _, err := ValidateClassPathWitness(class, witness, observations); err != nil {
		t.Fatal(err)
	}
	observations.Forward = observations.Forward[:len(observations.Forward)-1]
	assertClassPathFailure(t, class, witness, observations, "unambiguously select the whole packet class")
}

func TestIPv6ClassPathRequiresFullReturnAndMinimumMTU(t *testing.T) {
	class, witness, observations := classWitnessFixture()
	witness.Trace.Family = domain.PathIPv6
	for _, direction := range []*domain.DirectionalPathInput{&witness.Trace.Forward, &witness.Trace.Return} {
		for i := range direction.States {
			direction.States[i].Family = domain.PathIPv6
		}
	}
	address := netip.MustParseAddr
	class.Source = AddressClass{First: address("2001:db8:1::"), Last: address("2001:db8:1::f")}
	class.Destination = AddressClass{First: address("2001:db8:2::"), Last: address("2001:db8:2::f")}
	witness.IngressSourceRange = netip.MustParsePrefix("2001:db8:1::/64")
	witness.PacketContexts[0].Source, witness.PacketContexts[0].Destination = class.Source.First, class.Destination.First
	witness.PacketContexts[1].Source, witness.PacketContexts[1].Destination = class.Destination.First, class.Source.First
	witness.PacketContexts[1].Length = 1280
	for _, hops := range [][]domain.PathHopObservation{witness.ForwardHops, witness.ReturnHops} {
		for i := range hops {
			hops[i].SelectedPrefix = netip.MustParsePrefix("::/0")
			hops[i].Gateway = address("fe80::1")
			hops[i].ConnectedPrefix = netip.MustParsePrefix("fe80::/64")
		}
	}
	for i := range observations.Forward {
		observations.Forward[i].Packets = class
	}
	for i := range observations.Return {
		observations.Return[i].Packets = reverseClass(class)
	}
	if _, err := ValidateClassPathWitness(class, witness, observations); err != nil {
		t.Fatal(err)
	}
	witness.ReturnHops[0].IncomingMTU = 1279
	assertClassPathFailure(t, class, witness, observations, "MTU")
	witness.ReturnHops[0].IncomingMTU = 1280
	observations.Return = observations.Return[:1]
	assertClassPathFailure(t, class, witness, observations, "unambiguously select the whole packet class")
}

func TestClassPathRequiresReciprocalAddressOnlyNAT(t *testing.T) {
	class, witness, observations := classWitnessFixture()
	forwardLast := &witness.Trace.Forward.States[2]
	forwardLast.PacketContextID = "outbound"
	// The test fixture returns through the node that performed SNAT.
	witness.Trace.Return.States[0].PacketContextID = "return-on-wire"
	witness.Trace.Return.States[1].PacketContextID = "return-on-wire"
	witness.Trace.Return.States[1].NodeID = "n2"
	witness.ForwardHops[1].NATLeaseID = "nat-lease"
	witness.ReturnHops[1].NATLeaseID = "nat-lease"
	witness.NATLeases = []domain.PathNATLease{{ID: "nat-lease", TenantID: "tenant", NodeID: "n2"}}
	original := witness.PacketContexts[0]
	external := netip.MustParseAddr("198.51.100.21")
	witness.PacketContexts = append(witness.PacketContexts,
		domain.PathPacketContext{ID: "outbound", Source: external, Destination: original.Destination, Length: 1400},
		domain.PathPacketContext{ID: "return-on-wire", Source: original.Destination, Destination: external, Length: 1200})
	if _, err := ValidatePathWitness(witness); err != nil {
		t.Fatal(err)
	}
	assertClassPathFailure(t, class, witness, observations, "unambiguously select the whole packet class")
	class.Source = AddressClass{First: original.Source, Last: original.Source}
	observations.Forward[1].Packets.Source = class.Source
	observations.Forward[1].Translation = AddressTranslation{LeaseID: "nat-lease", Source: external}
	reply := reverseClass(class)
	reply.Destination = AddressClass{First: external, Last: external}
	for index := range observations.Return {
		observations.Return[index].Packets = reply
	}
	observations.Return[1].Translation = AddressTranslation{LeaseID: "nat-lease", Destination: original.Source}
	if _, err := ValidateClassPathWitness(class, witness, observations); err != nil {
		t.Fatal(err)
	}
	observations.Return[1].Translation = AddressTranslation{}
	assertClassPathFailure(t, class, witness, observations, "unambiguously select the whole packet class")
}

func assertClassPathFailure(t *testing.T, class PacketClass, witness domain.PathWitnessInput, observations PathClassObservations, reason string) {
	t.Helper()
	result, err := ValidateClassPathWitness(class, witness, observations)
	if !errors.Is(err, ErrUnverifiedPath) || !strings.Contains(err.Error(), reason) || result.TenantID != "" {
		t.Fatalf("wanted %q and no path, got %+v %v", reason, result, err)
	}
}

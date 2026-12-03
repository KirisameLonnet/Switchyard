//go:build linux

package agent

import (
	"errors"
	"net/netip"
	"testing"

	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
)

func TestOpenWrtPolicyPreparationReusesOwnedIngressAndEgressLeases(t *testing.T) {
	addr := netip.MustParseAddr
	prefix := netip.MustParsePrefix
	lease := domain.OpenWrtForwardLease{LeaseID: "policy", NetworkInterface: "lan"}
	known := func(network, device, egressNetwork, egress, source, reply, gateway string, mark uint32) domain.OpenWrtPolicyRouteLease {
		return domain.OpenWrtPolicyRouteLease{IngressNetwork: network, Path: domain.OpenWrtNativeRouteLease{
			Forward: lease, EgressNetwork: egressNetwork,
			IPv4:  &domain.OpenWrtPathSections{Lookup: egressNetwork + "_lookup", Terminal: egressNetwork + "_terminal", Route: egressNetwork + "_route"},
			Reply: &domain.OpenWrtReplyPrefixes{IPv4: prefix(reply)},
			Native: domain.NativeRouteLease{Device: 1, Inode: 1, Ingress: device, Egress: egress, Mark: mark, Mask: 0xff0000,
				Table: 10001, LookupPriority: 80, TerminalPriority: 81,
				Packets: []domain.NativeRoutePacket{{Source: addr(source), Destination: addr("203.0.113.20"), Gateway: addr(gateway)}}},
		}}
	}
	lan := known("lan", "eth2", "wan", "eth0", "10.64.10.11", "10.64.10.0/24", "192.0.2.1", 0x10000)
	tunnel := known("vpn_clients", "wg1", "remote_exit", "tun0", "10.66.10.13", "10.66.10.0/24", "172.19.0.2", 0x20000)
	selection := domain.LinuxRouteSelection{SubjectID: "new-client", EgressID: "residential",
		Ingress: "eth2", Egress: "tun0", Source: addr("10.64.10.19"), Gateway: addr("172.19.0.2"),
		Destination: addr("203.0.113.64"), DestinationLast: addr("203.0.113.127"), Mark: 0x20000, Mask: 0xff0000,
		Table: 10001, LookupPriority: 80, TerminalPriority: 81}
	program := domain.OpenWrtPolicyProgram{Lease: lease, Routing: domain.LinuxRoutedProgram{Routes: []domain.LinuxRouteSelection{selection}}}
	candidate, err := openWrtCandidateUsingLeases(program, 4, 4026531840, []domain.OpenWrtPolicyRouteLease{lan, tunnel, tunnel}, nil)
	if err != nil {
		t.Fatal(err)
	}
	row := candidate.Paths[0]
	packet := row.Path.Native.Packets[0]
	if row.IngressNetwork != "lan" || row.Path.EgressNetwork != "remote_exit" || *row.Path.IPv4 != *tunnel.Path.IPv4 ||
		row.Path.Reply.IPv4 != prefix("10.64.10.0/24") || row.Path.Native.Inode != 4026531840 ||
		packet.Source != selection.Source || packet.Destination != selection.Destination || packet.DestinationLast.Addr != selection.DestinationLast {
		t.Fatalf("next draft substituted an old device, packet interval, or interface: %+v", row)
	}
	if _, err := openWrtCandidateUsingLeases(program, 4, 4026531840, []domain.OpenWrtPolicyRouteLease{lan}, nil); !errors.Is(err, openwrt.ErrRoutedLease) {
		t.Fatalf("accepted an unapproved egress: %v", err)
	}
	ambiguous := lan
	ambiguous.IngressNetwork = "other_lan"
	if _, err := openWrtCandidateUsingLeases(program, 4, 4026531840, []domain.OpenWrtPolicyRouteLease{lan, ambiguous, tunnel}, nil); !errors.Is(err, openwrt.ErrRoutedReply) {
		t.Fatalf("accepted ambiguous ingress mapping: %v", err)
	}
}

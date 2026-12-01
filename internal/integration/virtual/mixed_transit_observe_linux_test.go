//go:build linux

package virtual

import (
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxroute"
)

func TestMixedTransitReturnKernel(t *testing.T) {
	parent, phase := os.Getenv("SWITCHYARD_MIXED_PARENT_NS"), os.Getenv("SWITCHYARD_MIXED_PHASE")
	if parent == "" && phase == "" {
		t.Skip("requires the disposable mixed Linux and OPNsense topology")
	}
	const namespace = "/proc/thread-self/ns/net"
	actual, err := os.Readlink(namespace)
	if err != nil || parent == "" || actual == parent {
		t.Fatal("private Linux routing namespace required")
	}
	var ns unix.Stat_t
	if err := unix.Stat(namespace, &ns); err != nil {
		t.Fatal(err)
	}
	program := domain.LinuxRoutedProgram{NodeID: "linux-router", NamespaceID: "transit"}
	proof := domain.LinuxReturnProgram{
		Table:          unix.RT_TABLE_MAIN,
		TransitContext: "table-254",
		Transit: []domain.LinuxTransitReturnPath{
			mixedTransitPath("v4", domain.PathIPv4, "203.0.113.66", "192.0.2.42", "192.0.2.0/24"),
			mixedTransitPath("v6", domain.PathIPv6, "2001:db8:300::66", "2001:db8:100::42", "2001:db8:100::/64"),
		},
	}
	digest, err := linuxroute.InspectReturnProgram(t.Context(), program, proof, uint64(ns.Dev), ns.Ino)
	switch phase {
	case "ready":
		if err != nil || len(digest) != 64 {
			t.Fatalf("native Linux transit proof failed: %v", err)
		}
		t.Logf("Linux transit proof %s", digest)
	case "fault-v4", "fault-v6":
		if !errors.Is(err, linuxroute.ErrReturnPath) || digest != "" {
			t.Fatalf("the selected more-specific return route produced a proof: %v", err)
		}
		if phase == "fault-v4" {
			proof.Transit = proof.Transit[1:]
		} else {
			proof.Transit = proof.Transit[:1]
		}
		digest, err = linuxroute.InspectReturnProgram(t.Context(), program, proof, uint64(ns.Dev), ns.Ino)
		if err != nil || len(digest) != 64 {
			t.Fatalf("the other address family lost its return proof: %v", err)
		}
		t.Logf("Linux return proof rejected %s and kept the other address family valid", phase)
	default:
		t.Fatal("unknown mixed topology phase")
	}
}

func mixedTransitPath(id string, family domain.PathAddressFamily, source, destination, network string) domain.LinuxTransitReturnPath {
	prefix := netip.MustParsePrefix(network)
	return domain.LinuxTransitReturnPath{
		Consumer: domain.NodeRecoveryScope{TenantID: "fixture", NodeID: "opnsense-router", NamespaceID: "pf"},
		RuleUUID: id,
		Snapshot: domain.PathSnapshotRef{SourceID: "isolated-routes", Version: "1", Digest: strings.Repeat("e", 64)},
		State: domain.ForwardingState{TenantID: "fixture", NodeID: "linux-router", Family: family, ID: "return-linux",
			IngressInterfaceID: "pf-link", RoutingContextID: "table-254", PacketContextID: id},
		Selection: domain.ForwardingSelection{Kind: domain.ForwardSelected, StateID: "return-linux", NextStateID: "return-client",
			RouteID: id, NextHopID: "client", OutgoingInterfaceID: "lan-out", LinkID: "client-wire"},
		Peer: domain.ForwardingState{TenantID: "fixture", NodeID: "linux-client", Family: family, ID: "return-client",
			IngressInterfaceID: "client-lan", RoutingContextID: "ip", PacketContextID: id},
		Packet: domain.PathPacketContext{ID: id, Source: netip.MustParseAddr(source), Destination: netip.MustParseAddr(destination),
			Length: 1400},
		Prefix: prefix, ConnectedPrefix: prefix,
	}
}

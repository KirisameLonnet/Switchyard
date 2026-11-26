//go:build linux

package linuxroute

import (
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
)

func TestInspectTransitReturnProgramIsolated(t *testing.T) {
	parent, mode := os.Getenv("SWITCHYARD_TRANSIT_PARENT_NS"), os.Getenv("SWITCHYARD_TRANSIT_CASE")
	if parent == "" || mode == "" {
		t.Skip("requires private network namespace fixture")
	}
	path := "/proc/thread-self/ns/net"
	actual, err := os.Readlink(path)
	if err != nil || actual == parent {
		t.Fatal("private routing namespace required")
	}
	var ns unix.Stat_t
	if err := unix.Stat(path, &ns); err != nil {
		t.Fatal(err)
	}
	program := domain.LinuxRoutedProgram{NodeID: "n1", NamespaceID: "linux-native"}
	proof := domain.LinuxReturnProgram{Table: unix.RT_TABLE_MAIN, TransitContext: "table-254", Transit: []domain.LinuxTransitReturnPath{
		isolatedTransitPath("a-v4", domain.PathIPv4, "198.51.100.40", "203.0.113.80", "203.0.113.0/24", "192.0.2.0/24", "192.0.2.2"),
		isolatedTransitPath("b-v6", domain.PathIPv6, "2001:db8:20::3", "2001:db8:10::2", "2001:db8:10::/64", "2001:db8:10::/64", ""),
		isolatedTransitPath("c-v6", domain.PathIPv6, "2001:db8:20::3", "2001:db8:40::2", "2001:db8:40::/64", "2001:db8:30::/64", "2001:db8:30::2"),
	}}
	want := ErrReturnPath
	switch mode {
	case "ready":
		want = nil
	case "wrong-table":
		proof.Table++
	case "wrong-namespace":
		ns.Ino++
		want = ErrScope
	case "mtu":
		want = ErrScope
	case "changed-gateway", "wrong-prefix", "gateway-adjacency", "source-selector", "router-disabled":
	default:
		t.Fatal("unknown isolated transit case")
	}
	got, err := InspectReturnProgram(t.Context(), program, proof, uint64(ns.Dev), ns.Ino)
	if want != nil {
		if !errors.Is(err, want) || got != "" {
			t.Fatalf("%s had an unexpected proof or error: %v", mode, err)
		}
		return
	}
	if err != nil || len(got) != 64 {
		t.Fatalf("both native on-link and gateway transit paths must verify: %v", err)
	}
	if again, err := InspectReturnProgram(t.Context(), program, proof, uint64(ns.Dev), ns.Ino); err != nil || again != got {
		t.Fatalf("unchanged native transit proof varied: %v", err)
	}
}

func isolatedTransitPath(id string, family domain.PathAddressFamily, source, destination, prefix, connected, gateway string) domain.LinuxTransitReturnPath {
	p := domain.LinuxTransitReturnPath{
		Consumer: domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "pf-router", NamespaceID: "pf"}, RuleUUID: id,
		Snapshot: domain.PathSnapshotRef{SourceID: "frozen-routes", Version: "1", Digest: strings.Repeat("e", 64)},
		State: domain.ForwardingState{TenantID: "tenant", NodeID: "n1", Family: family,
			ID: "linux", IngressInterfaceID: "pf-link", RoutingContextID: "table-254", PacketContextID: "reply"},
		Selection: domain.ForwardingSelection{Kind: domain.ForwardSelected, StateID: "linux", NextStateID: "peer",
			RouteID: id, NextHopID: "peer", OutgoingInterfaceID: "lan-out", LinkID: "native-ethernet"},
		Peer: domain.ForwardingState{TenantID: "tenant", NodeID: "remote-origin", Family: family,
			ID: "peer", IngressInterfaceID: "lan-peer", RoutingContextID: "ip", PacketContextID: "reply"},
		Packet: domain.PathPacketContext{ID: "reply", Source: netip.MustParseAddr(source), Destination: netip.MustParseAddr(destination), Length: 1400},
		Prefix: netip.MustParsePrefix(prefix), ConnectedPrefix: netip.MustParsePrefix(connected),
	}
	if gateway != "" {
		p.Gateway = netip.MustParseAddr(gateway)
	}
	return p
}

//go:build linux

package linuxroute

import (
	"errors"
	"net/netip"
	"os"
	"testing"

	"golang.org/x/sys/unix"
	"switchyard/internal/domain"
)

func TestInspectRoutedReturnProgramIsolated(t *testing.T) {
	parent, mode := os.Getenv("SWITCHYARD_ROUTED_RETURN_PARENT_NS"), os.Getenv("SWITCHYARD_ROUTED_RETURN_CASE")
	if parent == "" || mode == "" {
		t.Skip("requires the disposable routed return namespace fixture")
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
	program := domain.LinuxRoutedProgram{Routes: []domain.LinuxRouteSelection{
		{Ingress: "swy-lan", Egress: "swy-wan", Source: netip.MustParseAddr("192.0.2.10"), SourceLast: netip.MustParseAddr("192.0.2.30"),
			Destination: netip.MustParseAddr("198.51.100.2"), DestinationLast: netip.MustParseAddr("198.51.100.3"), MaxPacketBytes: 1400},
		{Ingress: "swy-lan", Egress: "swy-wan", Source: netip.MustParseAddr("2001:db8:1::10"), SourceLast: netip.MustParseAddr("2001:db8:1::30"),
			Destination: netip.MustParseAddr("2001:db8:2::2"), DestinationLast: netip.MustParseAddr("2001:db8:2::3"), MaxPacketBytes: 1400},
	}}
	proof := domain.LinuxReturnProgram{Table: unix.RT_TABLE_MAIN, RoutingContext: "table-254",
		Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8:1::/64")},
		Gateways: []domain.LinuxReturnGateway{
			{RouteIndex: 0, Gateway: netip.MustParseAddr("198.51.101.2"), GatewayPrefix: netip.MustParsePrefix("198.51.101.0/29")},
			{RouteIndex: 1, Gateway: netip.MustParseAddr("2001:db8:11::2"), GatewayPrefix: netip.MustParsePrefix("2001:db8:11::/64")},
		}}
	want := ErrReturnPath
	switch mode {
	case "ready":
		want = nil
	case "default":
		proof.Prefixes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
		want = nil
	case "link-local", "link-local-other-device-local":
		proof.Gateways[1].Gateway = netip.MustParseAddr("fe80::100")
		proof.Gateways[1].GatewayPrefix = netip.MustParsePrefix("fe80::/64")
		want = nil
	case "link-local-owned":
		proof.Gateways[1].Gateway = netip.MustParseAddr("fe80::100")
		proof.Gateways[1].GatewayPrefix = netip.MustParsePrefix("fe80::/64")
	case "wrong-v4-hop":
		proof.Gateways[0].Gateway = netip.MustParseAddr("198.51.101.3")
	case "wrong-v6-prefix":
		proof.Gateways[1].GatewayPrefix = netip.MustParsePrefix("2001:db8:11::/80")
	case "wrong-table":
		proof.Table++
	case "legacy-refuse-gateway":
		proof.Gateways = nil
		proof.RoutingContext = ""
	case "gateway-local", "onlink-bypass", "middle-specific", "v6-blackhole", "source-selector", "multipath":
	case "missing-link":
		want = ErrScope
	default:
		t.Fatal("unknown fixture case")
	}
	digest, err := InspectReturnProgram(t.Context(), program, proof, uint64(ns.Dev), ns.Ino)
	if want != nil {
		if !errors.Is(err, want) || digest != "" {
			t.Fatalf("%s accepted an unproved routed reply: %s %v", mode, digest, err)
		}
		return
	}
	if err != nil || len(digest) != 64 {
		t.Fatalf("%s did not prove the exact routed return: %v", mode, err)
	}
	repeated, err := InspectReturnProgram(t.Context(), program, proof, uint64(ns.Dev), ns.Ino)
	if err != nil || digest != repeated {
		t.Fatalf("%s changed an unchanged routed proof: %v", mode, err)
	}
	t.Logf("%s exact IPv4/IPv6 routed return digest %s", mode, digest)
}

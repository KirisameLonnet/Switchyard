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

func TestInspectReturnProgramIsolated(t *testing.T) {
	parent := os.Getenv("SWITCHYARD_RETURN_PARENT_NS")
	mode := os.Getenv("SWITCHYARD_RETURN_CASE")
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
	program := domain.LinuxRoutedProgram{Routes: []domain.LinuxRouteSelection{
		{Ingress: "swy-lan", Egress: "swy-wan", Source: netip.MustParseAddr("192.0.2.10"), SourceLast: netip.MustParseAddr("192.0.2.30"),
			Destination: netip.MustParseAddr("198.51.100.2"), DestinationLast: netip.MustParseAddr("198.51.100.3"), MaxPacketBytes: 1400},
		{Ingress: "swy-lan", Egress: "swy-wan", Source: netip.MustParseAddr("2001:db8:1::10"), SourceLast: netip.MustParseAddr("2001:db8:1::30"),
			Destination: netip.MustParseAddr("2001:db8:2::2"), DestinationLast: netip.MustParseAddr("2001:db8:2::3"), MaxPacketBytes: 1400},
	}}
	proof := domain.LinuxReturnProgram{Table: unix.RT_TABLE_MAIN,
		Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8:1::/64")}}
	want := ErrReturnPath
	switch mode {
	case "ready":
		want = nil
	case "wrong-table":
		proof.Table++
	case "wrong-namespace":
		ns.Ino++
		want = ErrScope
	case "missing-link":
		want = ErrScope
	case "ipv4-gateway", "ipv6-specific", "middle-more-specific", "source-selector", "multipath":
	default:
		t.Fatal("unrecognized fixture mode")
	}
	digest, err := InspectReturnProgram(t.Context(), program, proof, uint64(ns.Dev), ns.Ino)
	if want != nil {
		if !errors.Is(err, want) || digest != "" {
			t.Fatalf("%s produced an unexpected proof or error: %v", mode, err)
		}
		return
	}
	if err != nil || len(digest) != 64 {
		t.Fatalf("expected verified IPv4 and IPv6 return paths: %v", err)
	}
	second, err := InspectReturnProgram(t.Context(), program, proof, uint64(ns.Dev), ns.Ino)
	if err != nil || digest != second {
		t.Fatalf("unchanged native state produced another digest: %v", err)
	}
}

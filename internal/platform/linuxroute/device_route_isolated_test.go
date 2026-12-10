//go:build linux && switchyard_isolated_test

package linuxroute

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
	"switchyard/internal/domain"
)

func TestDeviceDefaultDualStackNativeAndTerminalRule(t *testing.T) {
	parent := os.Getenv("SWITCHYARD_ISOLATED_PARENT_NET")
	if parent == "" {
		t.Skip("requires a new isolated network namespace")
	}
	current, err := os.Readlink("/proc/self/ns/net")
	ifaces, ifErr := net.Interfaces()
	if err != nil || ifErr != nil || os.Geteuid() != 0 || current == parent || len(ifaces) != 1 || ifaces[0].Name != "lo" {
		t.Fatal("refusing non-isolated namespace")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.CommandContext(t.Context(), "ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	ip("link", "add", "in", "type", "veth", "peer", "name", "peer-in")
	ip("link", "set", "peer-in", "up")
	tun, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(tun)
	request, err := unix.NewIfreq("exit")
	if err != nil {
		t.Fatal(err)
	}
	request.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(tun, unix.TUNSETIFF, request); err != nil {
		t.Fatal(err)
	}
	if pointToPointDevice("peer-in") {
		t.Fatal("Ethernet misidentified as point-to-point")
	}
	ip("link", "set", "in", "up")
	ip("link", "set", "exit", "up")
	ip("addr", "add", "192.0.2.1/24", "dev", "in")
	ip("-6", "addr", "add", "2001:db8:1::1/64", "dev", "in", "nodad")
	if out, err := exec.CommandContext(t.Context(), "sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.in.rp_filter=0", "net.ipv4.conf.exit.rp_filter=0").CombinedOutput(); err != nil {
		t.Fatalf("isolated forwarding: %v %s", err, out)
	}
	var ns unix.Stat_t
	if err := unix.Stat("/proc/thread-self/ns/net", &ns); err != nil {
		t.Fatal(err)
	}
	for _, family := range []string{"-4", "-6"} {
		ip(family, "route", "add", "default", "dev", "exit", "table", "100", "proto", "static")
		ip(family, "rule", "add", "pref", "80", "fwmark", "0x100/0xf00", "lookup", "100")
		ip(family, "rule", "add", "pref", "81", "fwmark", "0x100/0xf00", "unreachable")
	}
	lease := Lease{Device: uint64(ns.Dev), Inode: ns.Ino, Ingress: "in", Egress: "exit", Mark: 0x100, Mask: 0xf00, Table: 100, LookupPriority: 80, TerminalPriority: 81,
		Packets: []Packet{{Source: netip.MustParseAddr("192.0.2.2"), Destination: netip.MustParseAddr("203.0.113.7"), DeviceRoute: true},
			{Source: netip.MustParseAddr("2001:db8:1::2"), Destination: netip.MustParseAddr("2001:db8:9::7"), DeviceRoute: true}}}
	if _, err := InspectNetifd(t.Context(), lease); err != nil {
		t.Fatalf("device default rejected by native FIB: %v", err)
	}
	program := domain.LinuxRoutedProgram{NodeID: "node", NamespaceID: "root", GuardNextHop: true}
	var prefixes []netip.Prefix
	for _, packet := range lease.Packets {
		program.Routes = append(program.Routes, domain.LinuxRouteSelection{Ingress: lease.Ingress, Egress: lease.Egress, Source: packet.Source, Destination: packet.Destination, DeviceRoute: true, Mark: lease.Mark, Mask: lease.Mask, Table: lease.Table, LookupPriority: lease.LookupPriority, TerminalPriority: lease.TerminalPriority, MaxPacketBytes: 1280})
		bits := 24
		if packet.Source.Is6() {
			bits = 64
		}
		prefixes = append(prefixes, netip.PrefixFrom(packet.Source, bits).Masked())
	}
	if _, err := InspectNetifdPolicy(t.Context(), program, lease.Device, lease.Inode, prefixes); err != nil {
		for _, args := range [][]string{{"-4", "route", "get", "192.0.2.2", "from", "203.0.113.7", "iif", "exit"}, {"-6", "route", "get", "2001:db8:1::2", "from", "2001:db8:9::7", "iif", "exit"}, {"-6", "route", "show"}} {
			out, e := exec.Command("ip", args...).CombinedOutput()
			t.Logf("diagnostic %v: %s (%v)", args, out, e)
		}
		t.Fatalf("policy/return proof: %v", err)
	}
	ip("-4", "route", "del", "default", "table", "100")
	ip("-4", "route", "add", "default", "dev", "exit") // Tempting unleased fallback must never be accepted.
	if _, err := InspectNetifd(t.Context(), lease); err == nil {
		t.Fatal("accepted main fallback after leased route vanished")
	}
	ip("-4", "route", "add", "default", "dev", "exit", "table", "100", "proto", "static")
	ip("-6", "rule", "del", "pref", "81")
	if _, err := InspectNetifd(t.Context(), lease); err == nil {
		t.Fatal("accepted missing terminal rule")
	}
}

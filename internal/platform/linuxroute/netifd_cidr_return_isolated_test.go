//go:build linux && switchyard_isolated_test

package linuxroute

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
	"switchyard/internal/domain"
)

func TestInspectNetifdPolicyRepliesCIDRAndRoutedReturn(t *testing.T) {
	parent := os.Getenv("SWITCHYARD_ISOLATED_PARENT_NET")
	if parent == "" {
		t.Skip("requires a new isolated network namespace")
	}
	current, err := os.Readlink("/proc/self/ns/net")
	ifaces, ifErr := net.Interfaces()
	if err != nil || ifErr != nil || os.Geteuid() != 0 || current == parent {
		t.Fatalf("refusing non-isolated namespace: euid=%d current=%s parent=%s err=%v ifErr=%v",
			os.Geteuid(), current, parent, err, ifErr)
	}
	for _, iface := range ifaces {
		switch iface.Name {
		case "lo", "gre0", "gretap0", "erspan0":
		default:
			t.Fatalf("unexpected interface %+v in isolated namespace", iface)
		}
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.CommandContext(t.Context(), "ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	ip("link", "add", "br0", "type", "bridge")
	ip("link", "add", "veth-lan", "type", "veth", "peer", "name", "peer-lan")
	ip("link", "set", "veth-lan", "master", "br0")
	ip("link", "set", "veth-lan", "up")
	ip("link", "set", "peer-lan", "up")
	ip("link", "set", "br0", "up")
	ip("addr", "add", "192.168.1.1/24", "dev", "br0")

	tun, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(tun)
	req, err := unix.NewIfreq("tun0")
	if err != nil {
		t.Fatal(err)
	}
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(tun, unix.TUNSETIFF, req); err != nil {
		t.Fatal(err)
	}
	ip("link", "set", "tun0", "up")
	if out, err := exec.CommandContext(t.Context(), "sysctl", "-qw",
		"net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=0",
		"net.ipv4.conf.br0.rp_filter=0", "net.ipv4.conf.tun0.rp_filter=0").CombinedOutput(); err != nil {
		t.Fatalf("sysctl: %v %s", err, out)
	}
	ip("route", "add", "192.168.10.0/24", "via", "192.168.1.10", "dev", "br0")
	ip("route", "add", "default", "dev", "tun0", "table", "10001", "proto", "static")
	ip("rule", "add", "pref", "80", "fwmark", "0x10000/0xff0000", "lookup", "10001")
	ip("rule", "add", "pref", "81", "fwmark", "0x10000/0xff0000", "unreachable")

	var ns unix.Stat_t
	if err := unix.Stat("/proc/thread-self/ns/net", &ns); err != nil {
		t.Fatal(err)
	}
	prefix := netip.MustParsePrefix
	addr := netip.MustParseAddr
	program := domain.LinuxRoutedProgram{
		NodeID: "dorm", NamespaceID: "root", GuardNextHop: true,
		Routes: []domain.LinuxRouteSelection{
			{
				Ingress: "br0", Egress: "tun0",
				Source: addr("192.168.1.0"), SourceLast: addr("192.168.1.255"),
				Destination: addr("203.0.113.10"), DeviceRoute: true,
				Mark: 0x10000, Mask: 0xff0000, Table: 10001,
				LookupPriority: 80, TerminalPriority: 81, MaxPacketBytes: 1280,
			},
			{
				Ingress: "br0", Egress: "tun0",
				Source: addr("192.168.10.0"), SourceLast: addr("192.168.10.255"),
				Destination: addr("203.0.113.10"), DeviceRoute: true,
				Mark: 0x10000, Mask: 0xff0000, Table: 10001,
				LookupPriority: 80, TerminalPriority: 81, MaxPacketBytes: 1280,
			},
		},
	}
	validReplies := []NetifdReply{
		{Prefix: prefix("192.168.1.0/24"), SampleSource: addr("192.168.1.50")},
		{
			Prefix:        prefix("192.168.10.0/24"),
			Gateway:       addr("192.168.1.10"),
			GatewayPrefix: prefix("192.168.1.0/24"),
			SampleSource:  addr("192.168.10.50"),
		},
	}
	if _, err := InspectNetifdPolicyReplies(t.Context(), program, uint64(ns.Dev), ns.Ino, validReplies); err != nil {
		t.Fatalf("expected direct LAN CIDR and routed downstream subnet to verify, got %v", err)
	}

	// Missing gateway declaration for routed return must fail.
	missingGW := append([]NetifdReply(nil), validReplies...)
	missingGW[1].Gateway, missingGW[1].GatewayPrefix = netip.Addr{}, netip.Prefix{}
	if _, err := InspectNetifdPolicyReplies(t.Context(), program, uint64(ns.Dev), ns.Ino, missingGW); !errors.Is(err, ErrReturnPath) {
		t.Fatalf("expected ErrReturnPath without routed gateway, got %v", err)
	}

	// Wrong gateway must fail.
	wrongGW := append([]NetifdReply(nil), validReplies...)
	wrongGW[1].Gateway = addr("192.168.1.11")
	if _, err := InspectNetifdPolicyReplies(t.Context(), program, uint64(ns.Dev), ns.Ino, wrongGW); !errors.Is(err, ErrReturnPath) {
		t.Fatalf("expected ErrReturnPath with mismatched gateway, got %v", err)
	}

	// Competing more-specific route inside the CIDR must fail.
	ip("route", "add", "192.168.10.128/25", "via", "192.168.1.11", "dev", "br0")
	if _, err := InspectNetifdPolicyReplies(t.Context(), program, uint64(ns.Dev), ns.Ino, validReplies); !errors.Is(err, ErrReturnPath) {
		t.Fatalf("expected ErrReturnPath with competing more-specific route, got %v", err)
	}
}

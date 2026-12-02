//go:build linux && switchyard_isolated_test

package agent

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/inventory"
	"switchyard/internal/platform/linuxnft"
)

func TestIsolatedNativeForwardingSamplesRefuseNAT(t *testing.T) {
	parent := os.Getenv("SWITCHYARD_ISOLATED_PARENT_NET")
	if parent == "" {
		t.Skip("requires an isolated Linux network namespace")
	}
	current, nsErr := os.Readlink("/proc/self/ns/net")
	interfaces, ifErr := net.Interfaces()
	if os.Geteuid() != 0 || nsErr != nil || current == parent || ifErr != nil ||
		len(interfaces) != 1 || interfaces[0].Name != "lo" {
		t.Fatal("the test requires an isolated loopback-only network namespace")
	}
	run := func(program string, args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), program, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v (%s)", program, args, err, out)
		}
		return string(out)
	}
	if strings.TrimSpace(run("nft", "list", "ruleset")) != "" {
		t.Fatal("isolated firewall was not empty")
	}
	run("ip", "link", "add", "from", "type", "veth", "peer", "name", "from-peer")
	run("ip", "link", "add", "toward", "type", "veth", "peer", "name", "toward-peer")
	for _, name := range []string{"from", "from-peer", "toward", "toward-peer"} {
		run("ip", "link", "set", name, "up")
	}
	run("ip", "address", "add", "192.0.2.1/24", "dev", "from")
	run("ip", "address", "add", "198.51.100.1/24", "dev", "toward")
	run("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=0",
		"net.ipv4.conf.from.rp_filter=0", "net.ipv4.conf.toward.rp_filter=0")
	source, destination := netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("198.51.100.2")
	probes := []LinuxForwardingProbe{{Source: source, Destination: destination, Ingress: "from"},
		{Source: destination, Destination: source, Ingress: "toward"}}
	observed := collectLinuxForwarding(t.Context(), probes)
	if len(observed) != 2 || observed[0].sample.Prefix.String() != "198.51.100.0/24" ||
		observed[1].sample.Prefix.String() != "192.0.2.0/24" || observed[0].outgoing != observed[1].source || observed[1].outgoing != observed[0].source {
		t.Fatalf("native FIB did not produce independently measured forward and return samples: %+v", observed)
	}
	t.Log("native FIB returned opposite interfaces and matching prefixes in a transparent Linux namespace")
	var namespace unix.Stat_t
	if err := unix.Stat("/proc/thread-self/ns/net", &namespace); err != nil {
		t.Fatal(err)
	}
	executor := RoutedExecutor{Leases: linuxnft.RoutedLease{Prerouting: linuxnft.BlockLease{Device: uint64(namespace.Dev), Inode: namespace.Ino, Table: "transit_test"}}}
	back := []compiler.LinuxMeshReturnPath{{Source: destination, Destination: source, Ingress: "toward", Egress: "from", Prefix: netip.MustParsePrefix("192.0.2.0/24")}}
	if err := executor.observeLinuxMeshReturn(t.Context(), back); err != nil {
		t.Fatal("the staged readback did not accept the actual reverse interface and route", err)
	}
	run("ip", "route", "replace", "192.0.2.2/32", "dev", "toward")
	if err := executor.observeLinuxMeshReturn(t.Context(), back); err == nil {
		t.Fatal("a changed reverse route passed stage readback")
	}
	run("ip", "route", "del", "192.0.2.2/32", "dev", "toward")
	run("nft", "add", "table", "inet", "transit_test")
	run("nft", "add", "chain", "inet", "transit_test", "forward", "{ type filter hook forward priority 0; policy accept; }")
	run("ip", "rule", "add", "priority", "10000", "fwmark", "0x100/0xf00", "protocol", "243", "lookup", "50000")
	owner := &LinuxMeshForwarding{Tables: []string{"transit_test"},
		Pool: domain.LinuxMeshPool{TableFirst: 50000, PriorityFirst: 10000, MarkMask: 0xf00, Slots: 8}}
	if observed := collectLinuxForwardingWithOwner(t.Context(), probes, owner); len(observed) != 2 {
		rules, err := inventory.ObserveLocalRules(t.Context())
		brief := make([]string, 0, len(rules.Rules))
		for _, rule := range rules.Rules {
			brief = append(brief, rule.Family+"/"+rule.Action+"/"+rule.Selector+"/"+strings.Join(rule.Diagnostics, ","))
		}
		t.Fatalf("the node's owned hooks and marked table prevented the unmarked observation: %v %v (%s / %s)", err, brief,
			run("ip", "-4", "-j", "rule", "show"), run("ip", "-6", "-j", "rule", "show"))
	}
	run("ip", "rule", "add", "priority", "10500", "from", "192.0.2.0/24", "lookup", "50001")
	if observed := collectLinuxForwardingWithOwner(t.Context(), probes, owner); len(observed) != 0 {
		t.Fatal("an unrelated source rule was accepted as owned")
	}
	run("ip", "rule", "del", "priority", "10500", "from", "192.0.2.0/24", "lookup", "50001")
	run("nft", "add", "chain", "inet", "transit_test", "post", "{ type nat hook postrouting priority 100; policy accept; }")
	run("nft", "add", "rule", "inet", "transit_test", "post", "oifname", "toward", "masquerade")
	if observed := collectLinuxForwarding(t.Context(), probes); len(observed) != 0 {
		t.Fatalf("FIB rows alone escaped a native NAT rule: %+v", observed)
	}
	if observed := collectLinuxForwardingWithOwner(t.Context(), probes, owner); len(observed) != 0 {
		t.Fatal("a native NAT rule was accepted in the owned table")
	}
	if err := executor.observeLinuxMeshReturn(t.Context(), back); err == nil {
		t.Fatal("actual NAT did not invalidate the staged return check")
	}
	t.Log("a native masquerade rule stopped the collector from reporting a source-preserving path")
}

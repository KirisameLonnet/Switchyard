//go:build linux && switchyard_isolated_test

package linuxnft

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// TestIsolatedLocalPolicyKeepsForwardingAndExcludesProbe proves the OUTPUT
// classifier and the forwarded classifier are independent: installing the
// local policy never touches the forwarded chains, probe-marked traffic and
// underlay prefixes stay unclassified, and both chains keep their own content.
func TestIsolatedLocalPolicyKeepsForwardingAndExcludesProbe(t *testing.T) {
	if os.Getenv("SWITCHYARD_LOCAL_POLICY_WORK") == "" {
		t.Skip("run internal/integration/linux/test_local_policy_isolated.sh")
	}
	if os.Geteuid() != 0 {
		t.Fatal("isolated mapped root required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	nftPath, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal(err)
	}
	ipPath, err := exec.LookPath("ip")
	if err != nil {
		t.Fatal(err)
	}
	run := func(name string, args ...string) []byte {
		t.Helper()
		out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %s %v", name, args, out, err)
		}
		return out
	}
	nft := func(input string, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, nftPath, args...)
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("nft %v: %s %v", args, out, err)
		}
		return out
	}
	run(ipPath, "link", "add", "lan", "type", "veth", "peer", "name", "lanp")
	run(ipPath, "link", "add", "tunA", "type", "veth", "peer", "name", "tunAp")
	run(ipPath, "link", "add", "tunB", "type", "veth", "peer", "name", "tunBp")
	for _, link := range []string{"lan", "lanp", "tunA", "tunAp", "tunB", "tunBp"} {
		run(ipPath, "link", "set", link, "up")
	}
	run(ipPath, "addr", "add", "192.0.2.1/24", "dev", "lan")
	run(ipPath, "addr", "add", "198.51.100.2/24", "dev", "tunA")
	run(ipPath, "addr", "add", "203.0.113.2/24", "dev", "tunB")
	run(ipPath, "route", "add", "default", "via", "198.51.100.1", "dev", "tunA")
	run(ipPath, "route", "add", "default", "via", "203.0.113.1", "dev", "tunB", "table", "101")
	run(ipPath, "-4", "rule", "add", "priority", "100", "fwmark", "0x12/0xff", "table", "101")
	run(ipPath, "-4", "rule", "add", "priority", "110", "fwmark", "0x12/0xff", "type", "unreachable")
	nft(`table inet local_test {
  chain forward_hook { type filter hook forward priority 0; policy accept; jump fwd_classify; }
  chain fwd_classify { comment "switchyard:fwd"; }
  chain output_hook { type route hook output priority -150; policy accept; jump local_out; }
  chain local_out { comment "switchyard:local-output"; }
}`, "-f", "-")
	before := string(nft("", "-j", "list", "chain", "inet", "local_test", "fwd_classify"))
	var stat unix.Stat_t
	if err := unix.Stat("/proc/thread-self/ns/net", &stat); err != nil {
		t.Fatal(err)
	}
	lease := LocalLease{BlockLease: BlockLease{TenantID: "tenant", NodeID: "router", Namespace: "root",
		Device: uint64(stat.Dev), Inode: stat.Ino, LeaseID: "local-output", Table: "local_test", Chain: "local_out",
		HookChain: "output_hook", Priority: -150}}
	uid := uint32(os.Geteuid())
	policy, err := localPolicyForTest(domain.LinuxLocalPolicy{ProbeMark: 0x5eed,
		UnderlayPrefixes: []netip.Prefix{netip.MustParsePrefix("82.139.215.229/32")},
		Classes: []domain.LinuxLocalPolicyClass{{
			ID: "resolver", Family: domain.PathIPv4, Destinations: []netip.Prefix{netip.MustParsePrefix("9.9.9.9/32")},
			Protocols: []uint8{17}, DestinationPorts: []domain.PortRange{{First: 53, Last: 53}},
			SocketOwnerUID: &uid, Egresses: []string{"tun-a", "tun-b"}}}}, localEgressesForTest())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ActivateLocalPolicy(ctx, nftPath, lease, policy); err != nil {
		t.Fatal(err)
	}
	if after := string(nft("", "-j", "list", "chain", "inet", "local_test", "fwd_classify")); after != before {
		t.Fatal("installing the local policy changed the forwarded classifier")
	}
	observation, err := ObserveLocalPolicy(ctx, nftPath, lease)
	if err != nil || !observation.Installed {
		t.Fatalf("local policy is not installed: %+v %v", observation, err)
	}
	chain := string(nft("", "-j", "list", "chain", "inet", "local_test", "local_out"))
	for _, want := range []string{"24301", "82.139.215.229", "53"} {
		if !strings.Contains(chain, want) {
			t.Fatalf("local OUTPUT chain is missing %q: %s", want, chain)
		}
	}
	// Switch the shared selector group and prove only the group's element
	// changed; the local classifier rules stay put.
	group := policy.Selectors[0]
	if err := SetLocalSelector(ctx, nftPath, lease, policy, group.ID, 1); err != nil {
		t.Fatalf("switch shared selector: %v", err)
	}
	if after := string(nft("", "-j", "list", "chain", "inet", "local_test", "local_out")); after != chain {
		t.Fatal("switching the selector rewrote the OUTPUT classification")
	}
}

// TestIsolatedLocalPolicySwitchMovesLocalTraffic proves, against the kernel,
// that a local-originated connection follows the shared selector element while
// probe-marked traffic and the underlay prefix keep their native path.
func TestIsolatedLocalPolicySwitchMovesLocalTraffic(t *testing.T) {
	if os.Getenv("SWITCHYARD_LOCAL_POLICY_WORK") == "" {
		t.Skip("run internal/integration/linux/test_local_policy_isolated.sh")
	}
	if os.Geteuid() != 0 {
		t.Fatal("isolated mapped root required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	nftPath, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal(err)
	}
	ipPath, err := exec.LookPath("ip")
	if err != nil {
		t.Fatal(err)
	}
	run := func(name string, args ...string) []byte {
		t.Helper()
		out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %s %v", name, args, out, err)
		}
		return out
	}
	nft := func(input string, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, nftPath, args...)
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("nft %v: %s %v", args, out, err)
		}
		return out
	}
	run(ipPath, "link", "add", "tunA", "type", "veth", "peer", "name", "tunAp")
	run(ipPath, "link", "add", "tunB", "type", "veth", "peer", "name", "tunBp")
	run(ipPath, "link", "add", "tunC", "type", "veth", "peer", "name", "tunCp")
	for _, link := range []string{"tunA", "tunAp", "tunB", "tunBp", "tunC", "tunCp"} {
		run(ipPath, "link", "set", link, "up")
	}
	run(ipPath, "addr", "add", "198.51.100.2/24", "dev", "tunA")
	run(ipPath, "addr", "add", "203.0.113.2/24", "dev", "tunB")
	run(ipPath, "addr", "add", "192.0.2.2/24", "dev", "tunC")
	// The native default is tunC; each candidate has its own table, so a
	// local packet only leaves on tunA or tunB if the mark re-routed it.
	run(ipPath, "route", "add", "default", "via", "192.0.2.1", "dev", "tunC")
	run(ipPath, "route", "add", "default", "via", "198.51.100.1", "dev", "tunA", "table", "101")
	run(ipPath, "route", "add", "default", "via", "203.0.113.1", "dev", "tunB", "table", "102")
	run(ipPath, "-4", "rule", "add", "priority", "100", "fwmark", "0x12/0xff", "table", "101")
	run(ipPath, "-4", "rule", "add", "priority", "101", "fwmark", "0x13/0xff", "table", "102")
	nft(`table inet local_test {
  chain output_hook { type route hook output priority -150; policy accept; jump local_out; }
  chain local_out { comment "switchyard:local-output"; }
  chain post { type filter hook postrouting priority 0; policy accept; }
  counter outA {}
  counter outB {}
  counter outC {}
  counter probe {}
  counter underlay {}
}`, "-f", "-")
	run(ipPath, "link", "add", "underlay", "type", "dummy")
	run(ipPath, "link", "set", "underlay", "up")
	run(ipPath, "addr", "add", "82.139.215.229/32", "dev", "underlay")
	run(ipPath, "route", "add", "82.139.215.229/32", "dev", "underlay")
	nft(`add rule inet local_test post meta nfproto ipv4 meta l4proto udp oifname "tunA" counter name outA
add rule inet local_test post meta nfproto ipv4 meta l4proto udp oifname "tunB" counter name outB
add rule inet local_test post meta nfproto ipv4 meta l4proto udp oifname "tunC" counter name outC
add rule inet local_test post meta mark 0x5eed counter name probe
add rule inet local_test post ip daddr 82.139.215.229 counter name underlay`, "-f", "-")
	var stat unix.Stat_t
	if err := unix.Stat("/proc/thread-self/ns/net", &stat); err != nil {
		t.Fatal(err)
	}
	lease := LocalLease{BlockLease: BlockLease{TenantID: "tenant", NodeID: "router", Namespace: "root",
		Device: uint64(stat.Dev), Inode: stat.Ino, LeaseID: "local-output", Table: "local_test", Chain: "local_out",
		HookChain: "output_hook", Priority: -150}}
	uid := uint32(os.Geteuid())
	policy, err := localPolicyForTest(domain.LinuxLocalPolicy{ProbeMark: 0x5eed,
		UnderlayPrefixes: []netip.Prefix{netip.MustParsePrefix("82.139.215.229/32")},
		Classes: []domain.LinuxLocalPolicyClass{{
			ID: "resolver", Family: domain.PathIPv4,
			Destinations: []netip.Prefix{netip.MustParsePrefix("9.9.9.9/32")},
			Protocols:    []uint8{17}, DestinationPorts: []domain.PortRange{{First: 53, Last: 53}},
			SocketOwnerUID: &uid, Egresses: []string{"tun-a", "tun-b"}}}}, localEgressesForTest())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ActivateLocalPolicy(ctx, nftPath, lease, policy); err != nil {
		t.Fatal(err)
	}
	counter := func(name string) int {
		t.Helper()
		var parsed struct {
			Nftables []struct {
				Counter *struct {
					Name    string `json:"name"`
					Packets int    `json:"packets"`
				} `json:"counter"`
			} `json:"nftables"`
		}
		if err := json.Unmarshal(nft("", "-j", "list", "counters", "table", "inet", "local_test"), &parsed); err != nil {
			t.Fatal(err)
		}
		for _, entry := range parsed.Nftables {
			if entry.Counter != nil && entry.Counter.Name == name {
				return entry.Counter.Packets
			}
		}
		return 0
	}
	send := func(destination string, mark int) {
		t.Helper()
		dialer := &net.Dialer{ControlContext: func(_ context.Context, _, _ string, socket syscall.RawConn) error {
			if mark == 0 {
				return nil
			}
			var setErr error
			err := socket.Control(func(fd uintptr) {
				setErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark)
			})
			if err != nil {
				return err
			}
			return setErr
		}}
		connection, err := dialer.DialContext(ctx, "udp4", destination)
		if err != nil {
			t.Fatalf("dial %s: %v", destination, err)
		}
		defer connection.Close()
		_, _ = connection.Write([]byte("probe"))
	}
	waitCounts := func(want map[string]int) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for {
			ok := true
			for name, value := range want {
				if counter(name) < value {
					ok = false
				}
			}
			if ok {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("counters did not reach %v: %v", want, map[string]int{
					"outA": counter("outA"), "outB": counter("outB"), "probe": counter("probe"), "underlay": counter("underlay")})
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	localBefore, probeBefore, underlayBefore := counter("outA"), counter("probe"), counter("underlay")
	nativeBefore := counter("outC")
	// Initial position selects tun-a, so an unmarked local UDP:53 connection
	// to the registered resolver is marked, re-routed and leaves on tunA
	// instead of the native default tunC.
	send("9.9.9.9:53", 0)
	waitCounts(map[string]int{"outA": localBefore + 1})
	if counter("outC") != nativeBefore {
		t.Fatal("the marked connection also left on the native default")
	}
	// A probe-marked socket must not be classified: it keeps the native
	// default (tunC) and is counted by the exclusion counter.
	send("9.9.9.9:53", 0x5eed)
	waitCounts(map[string]int{"probe": probeBefore + 1, "outC": nativeBefore + 1})
	// The underlay prefix is excluded by destination and keeps its native
	// dummy route.
	send("82.139.215.229:53", 0)
	waitCounts(map[string]int{"underlay": underlayBefore + 1})

	// One atomic switch of the shared group moves the local connection to the
	// next approved candidate without rewriting the classification rules.
	before := string(nft("", "-j", "list", "chain", "inet", "local_test", "local_out"))
	if err := SetLocalSelector(ctx, nftPath, lease, policy, policy.Selectors[0].ID, 1); err != nil {
		t.Fatal(err)
	}
	if after := string(nft("", "-j", "list", "chain", "inet", "local_test", "local_out")); after != before {
		t.Fatal("selector switch rewrote the local classification rules")
	}
	outBBefore, outABefore, probeAfter := counter("outB"), counter("outA"), counter("probe")
	send("9.9.9.9:53", 0)
	waitCounts(map[string]int{"outB": outBBefore + 1})
	if counter("outA") != outABefore {
		t.Fatal("the connection still left on the previous candidate")
	}
	// The probe and underlay exclusions are position independent.
	send("9.9.9.9:53", 0x5eed)
	waitCounts(map[string]int{"probe": probeAfter + 1})
}

func localEgressesForTest() []compiler.LinuxLocalEgress {
	return []compiler.LinuxLocalEgress{
		{ID: "tun-a", LeaseID: "routed-a", Interface: "tunA", Gateway: netip.MustParseAddr("198.51.100.1"),
			Mark: 0x12, Mask: 0xff, Table: 101, LookupPriority: 100, TerminalPriority: 110},
		{ID: "tun-b", LeaseID: "routed-b", Interface: "tunB", Gateway: netip.MustParseAddr("203.0.113.1"),
			Mark: 0x13, Mask: 0xff, Table: 102, LookupPriority: 100, TerminalPriority: 110},
	}
}

func localPolicyForTest(policy domain.LinuxLocalPolicy, egresses []compiler.LinuxLocalEgress) (domain.LinuxLocalPolicy, error) {
	return compiler.ResolveLinuxLocalPolicy(policy, egresses)
}

func TestLocalPolicyObservationJSONIsStable(t *testing.T) {
	raw, err := json.Marshal(LocalPolicyObservation{Generation: 1, Digest: strings.Repeat("a", 64), Installed: true})
	if err != nil || !strings.Contains(string(raw), `"installed":true`) {
		t.Fatalf("local policy observation shape changed: %s %v", raw, err)
	}
}

// TestIsolatedLocalFixedClassMatchesSourcePort proves, against the
// kernel, that a fixed local class selected by source port is
// marked, looked up through the ip rule and leaves on its own egress, while
// other source ports keep the native default.
func TestIsolatedLocalFixedClassMatchesSourcePort(t *testing.T) {
	if os.Getenv("SWITCHYARD_LOCAL_POLICY_WORK") == "" {
		t.Skip("run internal/integration/linux/test_local_policy_isolated.sh")
	}
	if os.Geteuid() != 0 {
		t.Fatal("isolated mapped root required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	nftPath, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal(err)
	}
	ipPath, err := exec.LookPath("ip")
	if err != nil {
		t.Fatal(err)
	}
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.CommandContext(ctx, name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %s %v", name, args, out, err)
		}
	}
	nftOut := func(input string, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, nftPath, args...)
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("nft %v: %s %v", args, out, err)
		}
		return out
	}
	run(ipPath, "link", "add", "tunA", "type", "veth", "peer", "name", "tunAp")
	run(ipPath, "link", "add", "tunB", "type", "veth", "peer", "name", "tunBp")
	for _, link := range []string{"tunA", "tunAp", "tunB", "tunBp"} {
		run(ipPath, "link", "set", link, "up")
	}
	run(ipPath, "addr", "add", "198.51.100.2/24", "dev", "tunA")
	run(ipPath, "addr", "add", "203.0.113.2/24", "dev", "tunB")
	run(ipPath, "route", "add", "default", "via", "198.51.100.1", "dev", "tunA")
	run(ipPath, "route", "add", "default", "via", "203.0.113.1", "dev", "tunB", "table", "102")
	run(ipPath, "-4", "rule", "add", "priority", "100", "fwmark", "0x13/0xff", "table", "102")
	run(ipPath, "-4", "rule", "add", "priority", "110", "fwmark", "0x13/0xff", "type", "unreachable")
	// The lease verifier only accepts a filter-type hook chain, as in production.
	nftOut(`table inet local_test {
  chain output_hook { type route hook output priority -150; policy accept; jump local_out; }
  chain local_out { comment "switchyard:local-output"; }
  chain post { type filter hook postrouting priority 0; policy accept; }
  counter outA {}
  counter outB {}
}`, "-f", "-")
	nftOut(`add rule inet local_test post meta nfproto ipv4 meta l4proto udp oifname "tunA" counter name outA
add rule inet local_test post meta nfproto ipv4 meta l4proto udp oifname "tunB" counter name outB`, "-f", "-")
	var stat unix.Stat_t
	if err := unix.Stat("/proc/thread-self/ns/net", &stat); err != nil {
		t.Fatal(err)
	}
	lease := LocalLease{BlockLease: BlockLease{TenantID: "tenant", NodeID: "router", Namespace: "root",
		Device: uint64(stat.Dev), Inode: stat.Ino, LeaseID: "local-output", Table: "local_test", Chain: "local_out",
		HookChain: "output_hook", Priority: -150}}
	install := func() {
		t.Helper()
		policy, err := localPolicyForTest(domain.LinuxLocalPolicy{ProbeMark: 0x5eed, Classes: []domain.LinuxLocalPolicyClass{{
			ID: "wg-return", Family: domain.PathIPv4, Protocols: []uint8{17},
			SourcePorts: []domain.PortRange{{First: 26666, Last: 26666}, {First: 51280, Last: 51280}},
			ExcludeDestinations: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"),
				netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")},
			Egresses: []string{"tun-b"},
		}}}, localEgressesForTest())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ActivateLocalPolicy(ctx, nftPath, lease, policy); err != nil {
			t.Fatal(err)
		}
	}
	counter := func(name string) int {
		t.Helper()
		var parsed struct {
			Nftables []struct {
				Counter *struct {
					Name    string `json:"name"`
					Packets int    `json:"packets"`
				} `json:"counter"`
			} `json:"nftables"`
		}
		if err := json.Unmarshal(nftOut("", "-j", "list", "counters", "table", "inet", "local_test"), &parsed); err != nil {
			t.Fatal(err)
		}
		for _, entry := range parsed.Nftables {
			if entry.Counter != nil && entry.Counter.Name == name {
				return entry.Counter.Packets
			}
		}
		return 0
	}
	send := func(source int, destination string) {
		t.Helper()
		connection, err := net.DialUDP("udp4", &net.UDPAddr{Port: source}, net.UDPAddrFromAddrPort(netip.MustParseAddrPort(destination)))
		if err != nil {
			t.Fatalf("dial %s from %d: %v", destination, source, err)
		}
		defer connection.Close()
		_, _ = connection.Write([]byte("probe"))
	}
	// expect sends once and requires exactly one more packet on the named leg
	// and none on the other, so a wrong leg fails rather than just lagging.
	expect := func(leg string, source int, destination string) {
		t.Helper()
		a, b := counter("outA"), counter("outB")
		send(source, destination)
		deadline := time.Now().Add(3 * time.Second)
		for counter("outA")+counter("outB") < a+b+1 {
			if time.Now().After(deadline) {
				t.Fatalf("no packet left for %s from %d", destination, source)
			}
			time.Sleep(20 * time.Millisecond)
		}
		time.Sleep(100 * time.Millisecond)
		gotA, gotB := counter("outA")-a, counter("outB")-b
		if leg == "A" && (gotA != 1 || gotB != 0) || leg == "B" && (gotA != 0 || gotB != 1) {
			t.Fatalf("%s from %d left on A=%d B=%d, want %s", destination, source, gotA, gotB, leg)
		}
	}
	install()
	// Source ports 26666 and 51280 go to the fixed egress.
	expect("B", 26666, "9.9.9.9:53")
	expect("B", 51280, "9.9.9.9:53")
	// A private destination is excluded: the reply to a LAN client stays on
	// the native route.
	expect("A", 26666, "10.20.30.40:53")
	expect("A", 51280, "192.168.77.1:53")
	expect("A", 26666, "172.16.5.5:53")
	expect("B", 26666, "172.32.0.1:53")
	// Other source ports keep the native default.
	expect("A", 26667, "9.9.9.9:53")
	expect("A", 0, "9.9.9.9:53")
}

// TestIsolatedLocalPolicyUpgradesFilterHookAndRejectsForeignHook proves a
// filter-typed OUTPUT hook, which would silently ignore every local mark, is
// replaced by a route-typed one in one transaction, and that a hook chain
// with any extra content is refused and left untouched.
func TestIsolatedLocalPolicyUpgradesFilterHookAndRejectsForeignHook(t *testing.T) {
	if os.Getenv("SWITCHYARD_LOCAL_POLICY_WORK") == "" {
		t.Skip("run internal/integration/linux/test_local_policy_isolated.sh")
	}
	if os.Geteuid() != 0 {
		t.Fatal("isolated mapped root required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	nftPath, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal(err)
	}
	nft := func(input string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, nftPath, args...)
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("nft %v: %s %v", args, out, err)
		}
		return string(out)
	}
	var stat unix.Stat_t
	if err := unix.Stat("/proc/thread-self/ns/net", &stat); err != nil {
		t.Fatal(err)
	}
	lease := LocalLease{BlockLease: BlockLease{TenantID: "tenant", NodeID: "router", Namespace: "root",
		Device: uint64(stat.Dev), Inode: stat.Ino, LeaseID: "local-output", Table: "local_test", Chain: "local_out",
		HookChain: "output_hook", Priority: -150}}
	policy, err := localPolicyForTest(domain.LinuxLocalPolicy{ProbeMark: 0x5eed, Classes: []domain.LinuxLocalPolicyClass{{
		ID: "wg-return", Family: domain.PathIPv4, Protocols: []uint8{17},
		SourcePorts: []domain.PortRange{{First: 26666, Last: 26666}}, Egresses: []string{"tun-b"}}}}, localEgressesForTest())
	if err != nil {
		t.Fatal(err)
	}
	hookType := func() string {
		t.Helper()
		var parsed struct {
			Nftables []struct {
				Chain *struct {
					Name string `json:"name"`
					Type string `json:"type"`
				} `json:"chain"`
			} `json:"nftables"`
		}
		if err := json.Unmarshal([]byte(nft("", "-j", "list", "chain", "inet", "local_test", "output_hook")), &parsed); err != nil {
			t.Fatal(err)
		}
		for _, entry := range parsed.Nftables {
			if entry.Chain != nil && entry.Chain.Name == "output_hook" {
				return entry.Chain.Type
			}
		}
		return ""
	}
	// A foreign extra rule in the hook chain is not the leased shape.
	nft(`table inet local_test {
  chain output_hook { type filter hook output priority -150; policy accept; jump local_out; counter; }
  chain local_out { comment "switchyard:local-output"; }
}`, "-f", "-")
	if _, err := ActivateLocalPolicy(ctx, nftPath, lease, policy); err == nil || errors.Is(err, ErrLeaseHookType) {
		t.Fatalf("a foreign hook chain was accepted or offered an upgrade: %v", err)
	}
	if hookType() != "filter" {
		t.Fatal("a rejected hook chain was modified")
	}
	nft("delete table inet local_test\n", "-f", "-")
	nft(`table inet local_test {
  chain output_hook { type filter hook output priority -150; policy accept; jump local_out; }
  chain local_out { comment "switchyard:local-output"; }
}`, "-f", "-")
	if _, err := PrepareLocalPolicy(ctx, nftPath, lease, policy); !errors.Is(err, ErrLeaseHookType) {
		t.Fatalf("prepare must report the filter-typed hook without changing it: %v", err)
	}
	if hookType() != "filter" {
		t.Fatal("prepare changed the hook chain")
	}
	if _, err := ActivateLocalPolicy(ctx, nftPath, lease, policy); err != nil {
		t.Fatalf("filter hook was not upgraded: %v", err)
	}
	if hookType() != "route" {
		t.Fatalf("hook chain type is %q after the upgrade", hookType())
	}
	observation, err := ObserveLocalPolicy(ctx, nftPath, lease)
	if err != nil || !observation.Installed {
		t.Fatalf("local policy is not installed after the upgrade: %+v %v", observation, err)
	}
}

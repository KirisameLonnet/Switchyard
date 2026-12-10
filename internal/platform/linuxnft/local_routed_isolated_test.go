//go:build linux && switchyard_isolated_test

package linuxnft

import (
	"context"
	"encoding/json"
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
  chain output_hook { type filter hook output priority -150; policy accept; jump local_out; }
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
	for _, link := range []string{"tunA", "tunAp", "tunB", "tunBp"} {
		run(ipPath, "link", "set", link, "up")
	}
	run(ipPath, "addr", "add", "198.51.100.2/24", "dev", "tunA")
	run(ipPath, "addr", "add", "203.0.113.2/24", "dev", "tunB")
	run(ipPath, "route", "add", "default", "via", "198.51.100.1", "dev", "tunA")
	run(ipPath, "route", "add", "default", "via", "203.0.113.1", "dev", "tunB", "table", "101")
	run(ipPath, "-4", "rule", "add", "priority", "100", "fwmark", "0x12/0xff", "table", "101")
	run(ipPath, "-4", "rule", "add", "priority", "110", "fwmark", "0x12/0xff", "type", "unreachable")
	nft(`table inet local_test {
  chain output_hook { type filter hook output priority -150; policy accept; jump local_out; }
  chain local_out { comment "switchyard:local-output"; }
  chain post { type filter hook postrouting priority 0; policy accept; }
  counter outA {}
  counter outB {}
  counter probe {}
  counter underlay {}
}`, "-f", "-")
	run(ipPath, "link", "add", "underlay", "type", "dummy")
	run(ipPath, "link", "set", "underlay", "up")
	run(ipPath, "addr", "add", "82.139.215.229/32", "dev", "underlay")
	run(ipPath, "route", "add", "82.139.215.229/32", "dev", "underlay")
	nft(`add rule inet local_test post oifname "tunA" counter name outA
add rule inet local_test post oifname "tunB" counter name outB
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
	// Initial position selects tun-a, so an unmarked local UDP:53 connection
	// to the registered resolver leaves on tunA.
	send("9.9.9.9:53", 0)
	waitCounts(map[string]int{"outA": localBefore + 1})
	// A probe-marked socket must not be classified: it keeps the native main
	// default (tunA) but is counted by the exclusion counter.
	send("9.9.9.9:53", 0x5eed)
	waitCounts(map[string]int{"probe": probeBefore + 1})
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
	outBBefore, probeAfter := counter("outB"), counter("probe")
	send("9.9.9.9:53", 0)
	waitCounts(map[string]int{"outB": outBBefore + 1})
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

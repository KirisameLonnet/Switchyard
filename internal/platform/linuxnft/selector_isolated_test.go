//go:build linux && switchyard_isolated_test

package linuxnft

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"net/netip"

	"golang.org/x/sys/unix"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// TestIsolatedSelectorSwitchMovesNewConnections proves one published policy
// group behaves as the design requires: the initial element carries traffic,
// one element update moves new connections while an established connection
// keeps the candidate its conntrack mark pins, an empty element blocks, and
// only approved positions are accepted.
func TestIsolatedSelectorSwitchMovesNewConnections(t *testing.T) {
	nft := selectorFixtureNFTCommand(t)
	nft(`add table inet sel_fixture
add chain inet sel_fixture pre { type filter hook output priority mangle; policy accept; }
add chain inet sel_fixture managed_pre { comment "switchyard:classified"; }
add chain inet sel_fixture managed_guard { comment "switchyard:guarded"; }
add rule inet sel_fixture pre jump managed_pre
add rule inet sel_fixture pre meta mark & 0xff000000 == 0x01000000 counter comment "probe-a"
add rule inet sel_fixture pre meta mark & 0xff000000 == 0x02000000 counter comment "probe-b"
`, "-f", "-")
	readChain := func(chain string) []byte { return nft("", "-j", "--", "list", "chain", "inet", "sel_fixture", chain) }
	var ns unix.Stat_t
	if err := unix.Stat("/proc/self/ns/net", &ns); err != nil {
		t.Fatal(err)
	}
	lease := func(chain, hook, id string) BlockLease {
		return BlockLease{TenantID: "tenant-a", NodeID: "router", Namespace: "isolated-router", Device: uint64(ns.Dev), Inode: ns.Ino,
			Table: "sel_fixture", Chain: chain, HookChain: hook, LeaseID: id, Priority: -150}
	}
	leases := RoutedLease{Prerouting: lease("managed_pre", "pre", "classified"), Forwarding: lease("managed_guard", "guard", "guarded")}
	const groupID = "0123456789abcdef"
	program := domain.LinuxRoutedProgram{NodeID: "router", NamespaceID: "isolated-router",
		NFTVersion: strings.Fields(string(nft("", "--version")))[1], GuardNextHop: true,
		Prerouting:     domain.LinuxRouteChain{Table: "sel_fixture", Chain: "managed_pre", LeaseID: "classified", BaseDigest: routedChainDigest(readChain("managed_pre"))},
		Forwarding:     domain.LinuxRouteChain{Table: "sel_fixture", Chain: "managed_guard", LeaseID: "guarded", BaseDigest: routedChainDigest(readChain("managed_guard"))},
		ManagedSources: []domain.LinuxForwardBlock{{SubjectID: "client", Interface: "lo", Source: netip.MustParsePrefix("192.0.2.10/32")}},
		Selectors: []domain.LinuxSelectorGroup{{ID: groupID, Family: domain.PathIPv4, Initial: 0,
			Candidates: []domain.LinuxSelectorCandidate{
				{Position: 0, EgressID: "direct", LeaseID: "direct", Interface: "lo", Gateway: netip.MustParseAddr("192.0.2.1"), Mark: 0x01000000, Mask: 0xff000000, Table: 4001},
				{Position: 1, EgressID: "proxy", LeaseID: "proxy", Interface: "lo", Gateway: netip.MustParseAddr("192.0.2.2"), Mark: 0x02000000, Mask: 0xff000000, Table: 4002},
			}}}}
	if !compiler.LinuxSelectorValid(program) {
		t.Fatal("the fixture selector group is not valid")
	}
	group := program.Selectors[0]
	if err := PrepareRoutedSelector(t.Context(), "/usr/bin/nft", "tenant-a", leases, program); err != nil {
		t.Fatal(err)
	}
	if err := PrepareRoutedSelector(t.Context(), "/usr/bin/nft", "tenant-a", leases, program); err != nil {
		t.Fatalf("repeated prepare is not idempotent: %v", err)
	}
	if err := ObserveSelector(t.Context(), "/usr/bin/nft", program, group.ID, 0); err != nil {
		t.Fatalf("initial element was not installed: %v", err)
	}

	// Enter the group exactly as the compiler-rendered classifier does.
	nft("add rule inet sel_fixture managed_pre ip saddr 192.0.2.10 ip daddr 192.0.2.9 goto "+
		compiler.LinuxSelectorGroupName(group.ID)+"\n", "-f", "-")
	marks := func() (float64, float64) {
		return selectorMarkCounter(t, nft, "probe-a"), selectorMarkCounter(t, nft, "probe-b")
	}

	for _, address := range []string{"192.0.2.10/32", "192.0.2.9/32"} {
		if out, err := exec.CommandContext(t.Context(), "ip", "addr", "add", address, "dev", "lo").CombinedOutput(); err != nil &&
			!strings.Contains(string(out), "File exists") {
			t.Fatalf("fixture address %s: %v %s", address, err, out)
		}
	}
	listener, err := net.Listen("tcp", "192.0.2.9:41000")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
		}
	}()
	dial := func() net.Conn {
		t.Helper()
		dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IP{192, 0, 2, 10}}}
		conn, err := dialer.Dial("tcp", "192.0.2.9:41000")
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		return conn
	}
	probe := func(conn net.Conn) {
		t.Helper()
		if _, err := conn.Write([]byte("switchyard-selector-probe")); err != nil {
			t.Fatalf("probe write: %v", err)
		}
		time.Sleep(150 * time.Millisecond)
	}

	established := dial()
	defer established.Close()
	probe(established)
	beforeA, _ := marks()
	if beforeA == 0 {
		t.Fatal("the initial approved candidate did not carry the first connection")
	}
	if err := SetSelector(t.Context(), "/usr/bin/nft", "tenant-a", leases, program, group.ID, 1); err != nil {
		t.Fatal(err)
	}
	if err := ObserveSelector(t.Context(), "/usr/bin/nft", program, group.ID, 1); err != nil {
		t.Fatalf("switched element was not read back: %v", err)
	}
	probe(established)
	afterA, _ := marks()
	if afterA != beforeA+1 {
		t.Fatalf("an established connection moved to the new candidate: probe-a %v -> %v", beforeA, afterA)
	}
	newConnection := dial()
	defer newConnection.Close()
	probe(newConnection)
	if _, afterB := marks(); afterB == 0 {
		t.Fatal("a new connection did not use the switched candidate")
	}
	if err := SetSelector(t.Context(), "/usr/bin/nft", "tenant-a", leases, program, group.ID, 9); !errors.Is(err, ErrSelector) {
		t.Fatalf("an out-of-range position was accepted: %v", err)
	}
	if err := SetSelector(t.Context(), "/usr/bin/nft", "tenant-a", leases, program, "ffffffffffffffff", 0); !errors.Is(err, ErrSelector) {
		t.Fatalf("an unknown group was accepted: %v", err)
	}
	// Reconciling the same version must not undo the approved local switch, or
	// a periodic prepare would silently move traffic back to the initial
	// candidate.
	if err := PrepareRoutedSelector(t.Context(), "/usr/bin/nft", "tenant-a", leases, program); err != nil {
		t.Fatalf("re-prepare after a switch: %v", err)
	}
	if err := ObserveSelector(t.Context(), "/usr/bin/nft", program, group.ID, 1); err != nil {
		t.Fatalf("re-prepare reset the approved switch: %v", err)
	}
	afterPrepare := dial()
	defer afterPrepare.Close()
	beforeA, beforeB := marks()
	probe(afterPrepare)
	againA, againB := marks()
	if againA != beforeA || againB != beforeB+1 {
		t.Fatalf("re-prepare moved new connections back: probe-a %v->%v probe-b %v->%v", beforeA, againA, beforeB, againB)
	}
	// Deleting the only element blocks the group instead of falling back to
	// the main table default route.
	if out, err := exec.CommandContext(t.Context(), "nft", "delete", "element", "inet", "sel_fixture",
		compiler.LinuxSelectorMapName(group.ID), "{", "0", "}").CombinedOutput(); err != nil {
		t.Fatalf("empty selector element: %v %s", err, out)
	}
	blockedDialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IP{192, 0, 2, 10}}, Timeout: 500 * time.Millisecond}
	if blocked, err := blockedDialer.Dial("tcp", "192.0.2.9:41000"); err == nil {
		blocked.Close()
		t.Fatalf("an empty selector element must block new connections: %s\n%s", nft("", "list", "chain", "inet", "sel_fixture", compiler.LinuxSelectorGroupName(group.ID)), nft("", "list", "map", "inet", "sel_fixture", compiler.LinuxSelectorMapName(group.ID)))
	}
	t.Log("selector switched new connections, pinned the established one, rejected unapproved positions, and blocked an empty group")
}

// selectorFixtureNFTCommand proves the test runs in a private, single-uid
// network namespace. Kernels built with GRE create down gre0, gretap0 and
// erspan0 devices in every new namespace, so the block fixtures' exact
// single-interface assertion does not apply here.
func selectorFixtureNFTCommand(t *testing.T) func(string, ...string) []byte {
	t.Helper()
	parent := os.Getenv("SWITCHYARD_ISOLATED_PARENT_NET")
	if parent == "" {
		t.Skip("requires an isolated user and network namespace")
	}
	namespace, nsErr := os.Readlink("/proc/self/ns/net")
	rawMap, mapErr := os.ReadFile("/proc/self/uid_map")
	uidMap := strings.Fields(string(rawMap))
	mapped, uidErr := strconv.ParseUint(os.Getenv("SWITCHYARD_ISOLATED_UID"), 10, 32)
	if os.Geteuid() != 0 || uidErr != nil || mapped == 0 || nsErr != nil || namespace == parent || mapErr != nil ||
		len(uidMap) != 3 || uidMap[0] != "0" || uidMap[1] != strconv.FormatUint(mapped, 10) || uidMap[2] != "1" {
		t.Fatal("unexpected test namespace")
	}
	if out, err := exec.CommandContext(t.Context(), "nft", "list", "table", "inet", "sel_fixture").CombinedOutput(); err == nil ||
		!strings.Contains(string(out), "No such file or directory") {
		t.Fatalf("fixture table is not private to this namespace: %s", out)
	}
	if out, err := exec.CommandContext(t.Context(), "ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("loopback: %v %s", err, out)
	}
	return func(input string, args ...string) []byte {
		t.Helper()
		command := exec.CommandContext(t.Context(), "nft", args...)
		command.Stdin = strings.NewReader(input)
		out, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("nft %s: %v %s", strings.Join(args, " "), err, out)
		}
		return out
	}
}

// selectorMarkCounter returns the packet count of one probe rule.
func selectorMarkCounter(t *testing.T, nft func(string, ...string) []byte, comment string) float64 {
	t.Helper()
	var live struct {
		Nftables []struct {
			Rule *struct {
				Comment string `json:"comment"`
				Expr    []struct {
					Counter *struct {
						Packets float64 `json:"packets"`
					} `json:"counter"`
				} `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(nft("", "-j", "--", "list", "chain", "inet", "sel_fixture", "pre"), &live); err != nil {
		t.Fatal(err)
	}
	for _, entry := range live.Nftables {
		if entry.Rule == nil || entry.Rule.Comment != comment {
			continue
		}
		for _, expression := range entry.Rule.Expr {
			if expression.Counter != nil {
				return expression.Counter.Packets
			}
		}
	}
	t.Fatalf("probe rule %q has no counter", comment)
	return 0
}

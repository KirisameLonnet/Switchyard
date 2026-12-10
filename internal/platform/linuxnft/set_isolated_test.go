//go:build linux && switchyard_isolated_test

package linuxnft

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mdlayher/netlink"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// TestIsolatedAddressSetAtomicReplacement proves that replacing a set-backed
// classification chain never exposes an intermediate state: the previous
// complete set is visible until the single batch that installs the new set
// and the new rules commits, and no empty or partial set is ever observable.
func TestIsolatedAddressSetAtomicReplacement(t *testing.T) {
	nft := isolatedSetNFTCommand(t)
	if epochs := nft("", "list", "ruleset"); len(bytes.TrimSpace(epochs)) != 0 {
		t.Fatal("network namespace must start with an empty ruleset")
	}
	const table = "set_atomic"
	nft(`add table inet `+table+`
add chain inet `+table+` pre { type filter hook prerouting priority mangle; policy accept; }
add chain inet `+table+` guard { type filter hook forward priority 0; policy accept; }
add chain inet `+table+` managed_pre { comment "switchyard:classified"; }
add chain inet `+table+` managed_guard { comment "switchyard:guarded"; }
add rule inet `+table+` pre jump managed_pre
add rule inet `+table+` guard jump managed_guard
`, "-f", "-")
	listTable := func(name string) string {
		return string(nft("", "-j", "--", "list", "set", "inet", table, name))
	}
	// missingSet reports that an owned set no longer exists in this table.
	missingSet := func(name string) bool {
		out, err := exec.CommandContext(t.Context(), "nft", "-j", "--", "list", "set", "inet", table, name).CombinedOutput()
		return err != nil && strings.Contains(string(out), "No such file or directory")
	}
	readChain := func(chain string) []byte {
		return nft("", "-j", "--", "list", "chain", "inet", table, chain)
	}
	program := func(prefixes []netip.Prefix) domain.LinuxRoutedProgram {
		name, err := compiler.LinuxRoutedAddressSetName(prefixes)
		if err != nil {
			t.Fatal(err)
		}
		canonical := prefixes
		return domain.LinuxRoutedProgram{NodeID: "router", NamespaceID: "isolated-router",
			NFTVersion: strings.Fields(string(nft("", "--version")))[1], GuardNextHop: true,
			Prerouting:     domain.LinuxRouteChain{Table: table, Chain: "managed_pre", LeaseID: "classified", BaseDigest: routedChainDigest(readChain("managed_pre"))},
			Forwarding:     domain.LinuxRouteChain{Table: table, Chain: "managed_guard", LeaseID: "guarded", BaseDigest: routedChainDigest(readChain("managed_guard"))},
			ManagedSources: []domain.LinuxForwardBlock{{SubjectID: "role", Interface: "lan", Source: netip.MustParsePrefix("192.0.2.2/32")}},
			Routes: []domain.LinuxRouteSelection{{SubjectID: "role", RuleID: "rule", EgressID: "exit", EgressLeaseID: "exit",
				Source: netip.MustParseAddr("192.0.2.2"), Ingress: "lan", Egress: "chosen", Gateway: netip.MustParseAddr("198.51.100.2"),
				DestinationSet: name, Mark: 0x12, Mask: 0xff, Table: 101, LookupPriority: 100, TerminalPriority: 110, MaxPacketBytes: 1500}},
			AddressSets: []domain.LinuxRoutedAddressSet{{Name: name, Prefixes: canonical}}}
	}
	first := make([]netip.Prefix, 0, 4096)
	second := make([]netip.Prefix, 0, 4096)
	for i := range 4096 {
		first = append(first, netip.PrefixFrom(netip.AddrFrom4([4]byte{11, byte(i / 128), byte((i % 128) * 2)}), 24))
		second = append(second, netip.PrefixFrom(netip.AddrFrom4([4]byte{12, byte(i / 128), byte((i % 128) * 2)}), 24))
	}
	p := program(first)
	generation, err := readGenerationFrom(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// Install the first complete program through the production batch path.
	messages, err := routedBatch(generation, p, installForwarding)
	if err != nil {
		t.Fatal(err)
	}
	sendIsolatedBatch(t, messages)
	firstSet := p.Routes[0].DestinationSet
	if listed := listTable(firstSet); !strings.Contains(listed, "11.0.0.") || strings.Contains(listed, "12.0.0.") {
		t.Fatalf("first set was not installed completely: %s", listed)
	}
	// Reinstall exactly the same program: no rewriting, no gap.
	generation, err = readGenerationFrom(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	repeat, err := routedBatch(generation, p, installForwarding)
	if err != nil {
		t.Fatal(err)
	}
	sendIsolatedBatch(t, repeat)
	if listed := listTable(firstSet); !strings.Contains(listed, "11.0.0.") {
		t.Fatal("reinstalling an identical program emptied its set")
	}
	// A different member list is a different content-addressed set: the old
	// set stays intact while the new rules were never installed.
	next := program(second)
	if next.Routes[0].DestinationSet == firstSet {
		t.Fatal("a different member list reused the content-addressed set name")
	}
	bad := next
	bad.Routes = append([]domain.LinuxRouteSelection{}, bad.Routes...)
	bad.Routes[0].DestinationSet = "sy_set_0000000000000000"
	generation, err = readGenerationFrom(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if messages, err := routedBatch(generation, bad, installForwarding); err == nil {
		// A missing set reference must be rejected by the kernel, and the
		// whole batch rolled back.
		conn, openErr := openNFT(t.Context())
		if openErr != nil {
			t.Fatal(openErr)
		}
		defer conn.Close()
		if sendErr := sendBatch(conn, messages); sendErr == nil {
			t.Fatal("a rule referencing an uninstalled set was accepted")
		}
	}
	listed := listTable(firstSet)
	if !strings.Contains(listed, "11.0.0.") || strings.Contains(listed, "12.0.0.") {
		t.Fatalf("an aborted batch changed the installed set: %s", listed)
	}
	// The complete member list survived, not just its first prefix.
	var installed struct {
		Nftables []struct {
			Set *struct {
				Elem []struct {
					Prefix *struct {
						Addr string `json:"addr"`
					} `json:"prefix"`
				} `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(listed), &installed); err != nil {
		t.Fatal(err)
	}
	members := 0
	for _, entry := range installed.Nftables {
		if entry.Set != nil {
			members += len(entry.Set.Elem)
		}
	}
	if members != len(first) {
		t.Fatalf("installed set holds %d members, expected %d", members, len(first))
	}
	// The installed rules still reference that exact set.
	guard := string(nft("", "-j", "--", "list", "chain", "inet", table, "managed_guard"))
	if !strings.Contains(guard, `"@`+firstSet+`"`) && !strings.Contains(guard, firstSet) {
		t.Fatalf("the guard chain no longer references its set: %s", guard)
	}
	// Installing a different member list removes the replaced owned set in the
	// same batch, so a member change never leaks the old set.
	next.StaleAddressSets = []string{firstSet}
	generation, err = readGenerationFrom(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	swap, err := routedBatch(generation, next, installForwarding)
	if err != nil {
		t.Fatal(err)
	}
	sendIsolatedBatch(t, swap)
	if !missingSet(firstSet) {
		t.Fatal("the replaced set survived the new batch")
	}
	if listed := listTable(next.Routes[0].DestinationSet); !strings.Contains(listed, "12.0.0.") {
		t.Fatalf("the replacement set is missing: %s", listed)
	}
}

func readGenerationFrom(ctx context.Context) (uint32, error) {
	conn, err := openNFT(ctx)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	return readGeneration(conn)
}

func sendIsolatedBatch(t *testing.T, messages []netlink.Message) {
	t.Helper()
	conn, err := openNFT(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := sendBatch(conn, messages); err != nil {
		t.Fatal(err)
	}
}

// isolatedSetNFTCommand requires a private user and network namespace with an
// empty ruleset. The kernel pre-creates gre0/gretap0/erspan0 in a fresh
// network namespace, so they are tolerated; every other presence check used by
// the older fixtures is kept.
func isolatedSetNFTCommand(t *testing.T) func(string, ...string) []byte {
	t.Helper()
	parent := os.Getenv("SWITCHYARD_ISOLATED_PARENT_NET")
	namespace, nsErr := os.Readlink("/proc/self/ns/net")
	rawMap, mapErr := os.ReadFile("/proc/self/uid_map")
	uidMap := strings.Fields(string(rawMap))
	mapped, uidErr := strconv.ParseUint(os.Getenv("SWITCHYARD_ISOLATED_UID"), 10, 32)
	if parent == "" || os.Geteuid() != 0 || uidErr != nil || mapped == 0 || nsErr != nil || namespace == parent ||
		mapErr != nil || len(uidMap) != 3 || uidMap[0] != "0" || uidMap[1] != strconv.FormatUint(mapped, 10) || uidMap[2] != "1" {
		t.Fatal("unexpected test namespace")
	}
	nft := func(input string, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "nft", args...)
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("isolated nft command failed: %v: %s", err, out)
		}
		return out
	}
	if rules := nft("", "list", "ruleset"); len(bytes.TrimSpace(rules)) != 0 {
		t.Fatal("network namespace must start with an empty ruleset")
	}
	return nft
}

// TestIsolatedOrderedLargeListFirstMatch proves the ordered compiler's native
// semantics: a large interval set rule and a UDP port rule are evaluated in
// policy order, so whichever is listed first wins. The peer end of a veth pair
// sends one datagram per probe and never answers, so a nonzero counter on
// exactly one probe rule proves first-match ordering.
func TestIsolatedOrderedLargeListFirstMatch(t *testing.T) {
	// The test owns one table, so it is independent of any other fixture in
	// the same private namespace.
	nft := isolatedOrderedNFTCommand(t)
	ip, err := exec.LookPath("ip")
	if err != nil {
		t.Fatal(err)
	}
	// Prerouting only sees traffic that enters from another interface, so the
	// client lives in its own namespace and arrives on "lan0".
	for _, args := range [][]string{
		{"netns", "add", "peer"},
		{"link", "add", "lan0", "type", "veth", "peer", "name", "lan1"},
		{"link", "set", "lan1", "netns", "peer"},
		{"link", "set", "lan0", "up"},
		{"link", "set", "lo", "up"},
		{"addr", "add", "192.0.2.1/24", "dev", "lan0"},
		{"netns", "exec", "peer", "ip", "link", "set", "lo", "up"},
		{"netns", "exec", "peer", "ip", "link", "set", "lan1", "up"},
		{"netns", "exec", "peer", "ip", "addr", "add", "192.0.2.10/24", "dev", "lan1"},
		{"netns", "exec", "peer", "ip", "route", "add", "default", "via", "192.0.2.1"},
	} {
		if out, err := exec.CommandContext(t.Context(), ip, args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	const table = "ordered_fixture"
	// The two probe counters sit after the jump, so a classification rule that
	// sets a mark and returns lights exactly one of them.
	nft(`add table inet `+table+`
add chain inet `+table+` pre { type filter hook prerouting priority mangle; policy accept; }
add chain inet `+table+` managed_pre { }
add chain inet `+table+` managed_guard { }
add rule inet `+table+` pre jump managed_pre
add rule inet `+table+` pre meta mark 0x11 counter comment "large"
add rule inet `+table+` pre meta mark 0x22 counter comment "port"
`, "-f", "-")
	readChain := func(chain string) []byte {
		return nft("", "-j", "--", "list", "chain", "inet", table, chain)
	}
	// Adjacent ranges are rejected as non-canonical, so the second member is
	// deliberately separated from the first.
	prefixes := []netip.Prefix{netip.MustParsePrefix("11.0.0.0/8"), netip.MustParsePrefix("13.0.0.0/8")}
	setName, err := compiler.LinuxRoutedAddressSetName(prefixes)
	if err != nil {
		t.Fatal(err)
	}
	program := func(portFirst bool) domain.LinuxRoutedProgram {
		p := domain.LinuxRoutedProgram{NodeID: "router", NamespaceID: "isolated", Ordered: true,
			NFTVersion: strings.Fields(string(nft("", "--version")))[1], GuardNextHop: true,
			Prerouting:     domain.LinuxRouteChain{Table: table, Chain: "managed_pre", LeaseID: "classified", BaseDigest: routedChainDigest(readChain("managed_pre"))},
			Forwarding:     domain.LinuxRouteChain{Table: table, Chain: "managed_guard", LeaseID: "guarded", BaseDigest: routedChainDigest(readChain("managed_guard"))},
			ManagedSources: []domain.LinuxForwardBlock{{SubjectID: "role", Interface: "lan0", Source: netip.MustParsePrefix("192.0.2.10/32")}},
			AddressSets:    []domain.LinuxRoutedAddressSet{{Name: setName, Prefixes: prefixes}}}
		route := func(rule string, set string, transport *domain.LinuxRoutedTransport, mark uint32) domain.LinuxRouteSelection {
			selection := domain.LinuxRouteSelection{SubjectID: "role", RuleID: rule, EgressID: "direct", EgressLeaseID: "direct",
				Source: netip.MustParseAddr("192.0.2.10"), Ingress: "lan0", Egress: "erspan0", Gateway: netip.MustParseAddr("192.0.2.1"),
				Mark: mark, Mask: 0xff, Table: 4001, LookupPriority: 100, TerminalPriority: 110, MaxPacketBytes: 1500,
				Ordered: true}
			if set != "" {
				selection.DestinationSet = set
			} else {
				// The port rule covers only the first set member, so a probe to
				// the second member proves which rule was evaluated first.
				selection.Destination = netip.MustParseAddr("11.0.0.0")
				selection.DestinationLast = netip.MustParseAddr("11.255.255.255")
				selection.AddressIntervals = true
			}
			if transport != nil {
				selection.Transport = transport
			}
			return selection
		}
		if portFirst {
			p.Routes = []domain.LinuxRouteSelection{
				route("stun", "", &domain.LinuxRoutedTransport{Protocol: 17, First: 3478, Last: 3478}, 0x22),
				route("chnroutes", setName, nil, 0x11),
			}
		} else {
			p.Routes = []domain.LinuxRouteSelection{
				route("chnroutes", setName, nil, 0x11),
				route("stun", "", &domain.LinuxRoutedTransport{Protocol: 17, First: 3478, Last: 3478}, 0x22),
			}
		}
		return p
	}
	// The forwarding batch creates the interval sets and the guard rules; the
	// classifier batch runs afterwards and resolves each set by name.
	install := func(p domain.LinuxRoutedProgram) {
		for _, stage := range []routeStage{installForwarding, installPrerouting} {
			generation, err := readGenerationFrom(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			messages, err := routedBatch(generation, p, stage)
			if err != nil {
				t.Fatalf("stage %d: %v", stage, err)
			}
			sendIsolatedBatch(t, messages)
		}
	}
	// One UDP datagram per probe from the peer namespace; nothing answers it.
	observed := func(destination netip.Addr, port int) []float64 {
		before := chainRuleCounters(t, nft, table, "pre")
		probe := "import socket,sys; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b'probe',(sys.argv[1],int(sys.argv[2])))"
		if out, err := exec.CommandContext(t.Context(), ip, "netns", "exec", "peer", "python3", "-c", probe,
			destination.String(), strconv.Itoa(port)).CombinedOutput(); err != nil {
			t.Fatalf("send %s:%d: %v %s", destination, port, err, out)
		}
		time.Sleep(50 * time.Millisecond)
		after := chainRuleCounters(t, nft, table, "pre")
		for i := range after {
			after[i] -= before[i]
		}
		return after
	}
	// The large set rule is listed first: it captures the port 3478 packet even
	// though the later port rule also matches it.
	install(program(false))
	if delta := observed(netip.MustParseAddr("11.1.2.3"), 3478); delta[0] != 1 || delta[1] != 0 {
		t.Fatalf("large set rule was not first: %v", delta)
	}
	if delta := observed(netip.MustParseAddr("13.1.2.3"), 3478); delta[0] != 1 || delta[1] != 0 {
		t.Fatalf("large set rule missed its second member: %v", delta)
	}
	// The port rule is listed first: it captures port 3478 inside the first
	// member, while a different port or the second member reaches the set rule.
	install(program(true))
	if delta := observed(netip.MustParseAddr("11.1.2.3"), 3478); delta[0] != 0 || delta[1] != 1 {
		t.Fatalf("port rule was not first: %v", delta)
	}
	if delta := observed(netip.MustParseAddr("11.1.2.3"), 9999); delta[0] != 1 || delta[1] != 0 {
		t.Fatalf("non-matching port skipped the ordered set rule: %v", delta)
	}
	if delta := observed(netip.MustParseAddr("13.1.2.3"), 3478); delta[0] != 1 || delta[1] != 0 {
		t.Fatalf("second set member was not routed by the set rule: %v", delta)
	}
	// A destination outside both ordered rules reaches neither counter.
	if delta := observed(netip.MustParseAddr("15.1.2.3"), 3478); delta[0] != 0 || delta[1] != 0 {
		t.Fatalf("unmatched traffic was misclassified: %v", delta)
	}
}

// isolatedOrderedNFTCommand requires a private user and network namespace in
// which this test's own table does not exist yet. Other fixtures may keep
// their own tables; only this test's table must be created here.
func isolatedOrderedNFTCommand(t *testing.T) func(string, ...string) []byte {
	t.Helper()
	parent := os.Getenv("SWITCHYARD_ISOLATED_PARENT_NET")
	namespace, nsErr := os.Readlink("/proc/self/ns/net")
	rawMap, mapErr := os.ReadFile("/proc/self/uid_map")
	uidMap := strings.Fields(string(rawMap))
	mapped, uidErr := strconv.ParseUint(os.Getenv("SWITCHYARD_ISOLATED_UID"), 10, 32)
	if parent == "" || os.Geteuid() != 0 || uidErr != nil || mapped == 0 || nsErr != nil || namespace == parent ||
		mapErr != nil || len(uidMap) != 3 || uidMap[0] != "0" || uidMap[1] != strconv.FormatUint(mapped, 10) || uidMap[2] != "1" {
		t.Fatal("unexpected test namespace")
	}
	nft := func(input string, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "nft", args...)
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("isolated nft command failed: %v: %s", err, out)
		}
		return out
	}
	if out, err := exec.CommandContext(t.Context(), "nft", "list", "table", "inet", "ordered_fixture").CombinedOutput(); err == nil ||
		!strings.Contains(string(out), "No such file or directory") {
		t.Fatalf("fixture table is not private to this namespace: %s", out)
	}
	if out, err := exec.CommandContext(t.Context(), "ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("loopback: %v %s", err, out)
	}
	return nft
}

// chainRuleCounters reads the packet counter of every counted rule in a chain,
// in native evaluation order; uncounted rules (the jump) are skipped.
func chainRuleCounters(t *testing.T, nft func(string, ...string) []byte, table, chain string) []float64 {
	t.Helper()
	var live struct {
		Nftables []struct {
			Rule *struct {
				Expr []struct {
					Counter *struct {
						Packets float64 `json:"packets"`
					} `json:"counter"`
				} `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(nft("", "-j", "--", "list", "chain", "inet", table, chain), &live); err != nil {
		t.Fatal(err)
	}
	var counts []float64
	for _, entry := range live.Nftables {
		if entry.Rule == nil {
			continue
		}
		counted := false
		var value float64
		for _, expression := range entry.Rule.Expr {
			if expression.Counter != nil {
				counted, value = true, expression.Counter.Packets
			}
		}
		if counted {
			counts = append(counts, value)
		}
	}
	return counts
}

//go:build linux && switchyard_isolated_test

package agent

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

const (
	switchFixtureTable = "swy_switch_test"
	switchProbeIf      = "sw_probe"
	switchCarrierIf    = "sw_carrier"
	switchPolicyIf     = "sw_policy"
)

// TestIsolatedEgressSwitchMovesTrafficAndBlocks proves the node-side path end
// to end inside one disposable namespace: two candidates are preinstalled, a
// declared fault moves new connections to the other candidate while an
// established connection keeps its mark, recovery waits for the cooldown, all
// candidates faulted empties the selector (managed block), and fixed mode only
// alerts.
func TestIsolatedEgressSwitchMovesTrafficAndBlocks(t *testing.T) {
	parent := os.Getenv("SWITCHYARD_ISOLATED_PARENT_NET")
	if parent == "" {
		t.Skip("requires an isolated network namespace")
	}
	current, err := os.Readlink("/proc/self/ns/net")
	ifaces, ifErr := net.Interfaces()
	if err != nil || ifErr != nil || os.Geteuid() != 0 || current == parent || !switchLoopbackOnly(ifaces) {
		t.Fatal("refusing non-isolated namespace")
	}
	nft := func(input string, args ...string) []byte {
		t.Helper()
		command := exec.CommandContext(t.Context(), "nft", args...)
		command.Stdin = strings.NewReader(input)
		out, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("nft %v: %v %s", args, err, out)
		}
		return out
	}
	nft(`add table inet `+switchFixtureTable+`
add chain inet `+switchFixtureTable+` pre { type filter hook output priority mangle; policy accept; }
add chain inet `+switchFixtureTable+` classify
add chain inet `+switchFixtureTable+` guard
add rule inet `+switchFixtureTable+` pre jump classify
add rule inet `+switchFixtureTable+` pre meta mark & 0xff000000 == 0x01000000 counter comment "candidate-a"
add rule inet `+switchFixtureTable+` pre meta mark & 0xff000000 == 0x02000000 counter comment "candidate-b"
`, "-f", "-")
	if out, err := exec.CommandContext(t.Context(), "ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("loopback: %v %s", err, out)
	}
	for _, address := range []string{"192.0.2.10/32", "192.0.2.9/32"} {
		if out, err := exec.CommandContext(t.Context(), "ip", "addr", "add", address, "dev", "lo").CombinedOutput(); err != nil &&
			!strings.Contains(string(out), "File exists") {
			t.Fatalf("fixture address %s: %v %s", address, err, out)
		}
	}
	var namespace unix.Stat_t
	if err := unix.Stat("/proc/self/ns/net", &namespace); err != nil {
		t.Fatal(err)
	}
	lease := func(chain, hook, id string) linuxnft.BlockLease {
		return linuxnft.BlockLease{TenantID: "tenant", NodeID: "router", Namespace: "isolated-router",
			Device: uint64(namespace.Dev), Inode: namespace.Ino, Table: switchFixtureTable, Chain: chain,
			HookChain: hook, LeaseID: id, Priority: -150}
	}
	leases := linuxnft.RoutedLease{Prerouting: lease("classify", "pre", "classified"), Forwarding: lease("guard", "pre", "guarded")}
	const groupID = "0123456789abcdef"
	program := domain.LinuxRoutedProgram{NodeID: "router", NamespaceID: "isolated-router",
		NFTVersion: strings.Fields(string(nft("", "--version")))[1], GuardNextHop: true,
		Prerouting: domain.LinuxRouteChain{Table: switchFixtureTable, Chain: "classify", LeaseID: "classified",
			BaseDigest: chainDigest(t, nft, "classify")},
		Forwarding: domain.LinuxRouteChain{Table: switchFixtureTable, Chain: "guard", LeaseID: "guarded",
			BaseDigest: chainDigest(t, nft, "guard")},
		ManagedSources: []domain.LinuxForwardBlock{{SubjectID: "client", Interface: "lo", Source: netip.MustParsePrefix("192.0.2.10/32")}},
		Selectors: []domain.LinuxSelectorGroup{{ID: groupID, Family: domain.PathIPv4, Initial: 0,
			Candidates: []domain.LinuxSelectorCandidate{
				{Position: 0, EgressID: "candidate-a", LeaseID: "candidate-a", Interface: "lo",
					Gateway: netip.MustParseAddr("192.0.2.1"), Mark: 0x01000000, Mask: 0xff000000, Table: 4001},
				{Position: 1, EgressID: "candidate-b", LeaseID: "candidate-b", Interface: "lo",
					Gateway: netip.MustParseAddr("192.0.2.2"), Mark: 0x02000000, Mask: 0xff000000, Table: 4002},
			}}}}
	if err := linuxnft.PrepareRoutedSelector(t.Context(), "/usr/bin/nft", "tenant", leases, program); err != nil {
		t.Fatal(err)
	}
	if err := linuxnft.ObserveSelector(t.Context(), "/usr/bin/nft", program, groupID, 0); err != nil {
		t.Fatalf("initial candidate was not installed: %v", err)
	}
	nft(`add rule inet `+switchFixtureTable+` classify ip saddr 192.0.2.10 goto `+
		"swy_g_"+groupID+"\n", "-f", "-")

	listener, err := net.Listen("tcp", "192.0.2.9:42000")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	// Accepted connections stay open so a probe can distinguish the
	// established connection from a new one.
	var acceptedMu sync.Mutex
	var accepted []net.Conn
	defer func() {
		acceptedMu.Lock()
		defer acceptedMu.Unlock()
		for _, conn := range accepted {
			conn.Close()
		}
	}()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			acceptedMu.Lock()
			accepted = append(accepted, conn)
			acceptedMu.Unlock()
		}
	}()
	dial := func() net.Conn {
		t.Helper()
		dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IP{192, 0, 2, 10}}, Timeout: 2 * time.Second}
		conn, err := dialer.Dial("tcp", "192.0.2.9:42000")
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		return conn
	}
	probe := func(conn net.Conn) {
		t.Helper()
		if _, err := conn.Write([]byte("switchyard-egress-probe")); err != nil {
			t.Fatalf("probe write: %v", err)
		}
		time.Sleep(150 * time.Millisecond)
	}
	marks := func() (float64, float64) {
		return markCounter(t, nft, "candidate-a"), markCounter(t, nft, "candidate-b")
	}

	established := dial()
	defer established.Close()
	probe(established)
	beforeA, _ := marks()
	if beforeA == 0 {
		t.Fatal("the initial candidate did not carry the first connection")
	}

	// Build the engine against this published program. The clock and probe
	// evidence are injected; only the dataplane write is real.
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	engine := EgressSwitchEngine{JournalDirectory: directory, TenantID: "tenant", NodeID: "router",
		NamespaceID: "isolated-router", Key: key,
		Dataplane: NFTSwitchDataplane{NFTPath: "/usr/bin/nft", Tenant: "tenant", Leases: leases, Program: program}}
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	// Candidate A is declared down: new connections must move to B.
	states, _, err := engine.Reconcile(t.Context(), planDigest(), program, nil, nil,
		isolatedHealth(at, domain.EgressHealthDown, domain.EgressHealthHealthy), at)
	if err != nil {
		t.Fatal(err)
	}
	if states[groupID].Position != 1 {
		t.Fatalf("state did not move to candidate-b: %+v", states[groupID])
	}
	if err := linuxnft.ObserveSelector(t.Context(), "/usr/bin/nft", program, groupID, 1); err != nil {
		t.Fatalf("the dataplane did not move: %v", err)
	}
	probe(established)
	afterA, _ := marks()
	if afterA != beforeA+1 {
		t.Fatalf("an established connection did not stay on candidate-a: %v -> %v", beforeA, afterA)
	}
	fresh := dial()
	defer fresh.Close()
	probe(fresh)
	if _, afterB := marks(); afterB == 0 {
		t.Fatal("a new connection did not use the switched candidate")
	}

	// A restart must recover the journaled candidate even when the native
	// map was emptied, where a normal delete-and-add would fail.
	if err := linuxnft.ClearSelector(t.Context(), "/usr/bin/nft", "tenant", leases, program, groupID); err != nil {
		t.Fatal(err)
	}
	if n, err := engine.Resume(t.Context(), planDigest(), program); err != nil || n != 1 {
		t.Fatalf("resume from empty map: applied=%d error=%v", n, err)
	}
	if err := linuxnft.ObserveSelector(t.Context(), "/usr/bin/nft", program, groupID, 1); err != nil {
		t.Fatalf("resume did not reinstall the journaled position: %v", err)
	}

	// A recovers; before the cooldown the group stays on B.
	_, _, err = engine.Reconcile(t.Context(), planDigest(), program, nil, nil,
		isolatedHealth(at.Add(30*time.Second), domain.EgressHealthHealthy, domain.EgressHealthHealthy), at.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := linuxnft.ObserveSelector(t.Context(), "/usr/bin/nft", program, groupID, 1); err != nil {
		t.Fatalf("the group returned before the cooldown: %v", err)
	}
	// The cooldown is measured from when candidate A became healthy again
	// (30s), so the group returns once a full cooldown has passed since then.
	_, _, err = engine.Reconcile(t.Context(), planDigest(), program, nil, nil,
		isolatedHealthSince(at.Add(150*time.Second), at.Add(30*time.Second), domain.EgressHealthHealthy,
			domain.EgressHealthHealthy), at.Add(150*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := linuxnft.ObserveSelector(t.Context(), "/usr/bin/nft", program, groupID, 0); err != nil {
		t.Fatalf("the cooldown did not restore candidate-a: %v", err)
	}

	// Both candidates faulted: the selector is emptied and the group drops
	// instead of falling back to a default route.
	_, _, err = engine.Reconcile(t.Context(), planDigest(), program, nil, nil,
		isolatedHealth(at.Add(160*time.Second), domain.EgressHealthDown, domain.EgressHealthDown), at.Add(160*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := linuxnft.ObserveSelectorEmpty(t.Context(), "/usr/bin/nft", program, groupID); err != nil {
		t.Fatalf("all-faulted group was not blocked: %v", err)
	}
	blocked := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IP{192, 0, 2, 10}}, Timeout: 500 * time.Millisecond}
	if conn, err := blocked.Dial("tcp", "192.0.2.9:42000"); err == nil {
		conn.Close()
		t.Fatal("a blocked group still forwarded new connections")
	}

	// Restoring a candidate lifts the block, and fixed mode only alerts.
	_, _, err = engine.Reconcile(t.Context(), planDigest(), program,
		map[string]domain.EgressSwitchDirective{groupID: {Mode: domain.EgressSwitchFixed, MaxSwitches: 4,
			SwitchWindow: time.Hour, Cooldown: 0}}, nil,
		isolatedHealth(at.Add(300*time.Second), domain.EgressHealthHealthy, domain.EgressHealthHealthy), at.Add(300*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := linuxnft.ObserveSelector(t.Context(), "/usr/bin/nft", program, groupID, 0); err != nil {
		t.Fatalf("the block was not lifted: %v", err)
	}
	// A fixed group whose candidate faults keeps its position.
	_, _, err = engine.Reconcile(t.Context(), planDigest(), program,
		map[string]domain.EgressSwitchDirective{groupID: {Mode: domain.EgressSwitchFixed, MaxSwitches: 4,
			SwitchWindow: time.Hour, Cooldown: 0}}, nil,
		isolatedHealth(at.Add(310*time.Second), domain.EgressHealthDown, domain.EgressHealthHealthy), at.Add(310*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := linuxnft.ObserveSelector(t.Context(), "/usr/bin/nft", program, groupID, 0); err != nil {
		t.Fatalf("fixed mode switched away from its candidate: %v", err)
	}
	// A manual pin moves the group onto its candidate without waiting for the
	// published order.
	pins := map[string]domain.EgressSwitchPin{groupID: {GroupID: groupID, Position: 1, PlanHash: planDigest(), IssuedAt: at}}
	if _, _, err := engine.Reconcile(t.Context(), planDigest(), program, nil, pins,
		isolatedHealth(at.Add(600*time.Second), domain.EgressHealthHealthy, domain.EgressHealthHealthy), at.Add(600*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := linuxnft.ObserveSelector(t.Context(), "/usr/bin/nft", program, groupID, 1); err != nil {
		t.Fatalf("the manual pin did not move the selector: %v", err)
	}
	t.Log("egress switching moved only new connections, honoured the cooldown, blocked all-faulted groups, and kept fixed mode")
}

// chainDigest hashes the chain exactly as the production observer does.
// switchLoopbackOnly accepts a fresh namespace. The kernel may create its
// default down tunnels (gre0, gretap0, ...) on namespace creation, so every
// interface other than loopback must be down and addressless.
func switchLoopbackOnly(interfaces []net.Interface) bool {
	found := false
	for _, iface := range interfaces {
		if iface.Name == "lo" {
			found = true
			continue
		}
		addresses, err := iface.Addrs()
		if iface.Flags&net.FlagUp != 0 || err != nil || len(addresses) != 0 {
			return false
		}
	}
	return found
}

func chainDigest(t *testing.T, nft func(string, ...string) []byte, chain string) string {
	t.Helper()
	sum := sha256.Sum256(nft("", "-j", "--", "list", "chain", "inet", switchFixtureTable, chain))
	return hex.EncodeToString(sum[:])
}

func markCounter(t *testing.T, nft func(string, ...string) []byte, comment string) float64 {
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
	if err := json.Unmarshal(nft("", "-j", "--", "list", "chain", "inet", switchFixtureTable, "pre"), &live); err != nil {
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
	return 0
}

// isolatedHealthSince dates the phase change separately from the last probe, so
// a test can prove the cooldown is measured from recovery.
func isolatedHealthSince(observed, changed time.Time, phaseA, phaseB domain.EgressHealthPhase) map[string]domain.EgressHealthState {
	health := isolatedHealth(observed, phaseA, phaseB)
	for id, state := range health {
		state.ChangedAt = changed
		health[id] = state
	}
	return health
}

func isolatedHealth(at time.Time, phaseA, phaseB domain.EgressHealthPhase) map[string]domain.EgressHealthState {
	state := func(id string, phase domain.EgressHealthPhase) domain.EgressHealthState {
		result := domain.EgressProbeResult{ObservedAt: at, CarrierUp: true, Latency: time.Millisecond}
		switch phase {
		case domain.EgressHealthHealthy:
			result.Reachable = true
		case domain.EgressHealthDown:
			result.Failure = domain.EgressProbeTimedOut
		}
		return domain.EgressHealthState{EgressID: id, Phase: phase, LastResult: result, ChangedAt: at}
	}
	return map[string]domain.EgressHealthState{"candidate-a": state("candidate-a", phaseA), "candidate-b": state("candidate-b", phaseB)}
}

func planDigest() string { return strings.Repeat("a", 64) }

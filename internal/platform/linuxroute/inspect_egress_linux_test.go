//go:build linux

package linuxroute

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
	"switchyard/internal/inventory"
)

func TestRouteProofPreservesDisjointIngressLookup(t *testing.T) {
	lease := Lease{Ingress: "wg2", Mark: 0x100, Mask: 0xf00, Table: 50100, LookupPriority: 10100, TerminalPriority: 10101}
	foreign := inventory.LinuxRuleObservation{Family: "ipv4", Priority: new(uint32(120)), Selector: "ingress",
		IngressInterface: "tun2", Action: "lookup", Table: new(uint32(102))}
	lookup := inventory.LinuxRuleObservation{Family: "ipv4", Priority: &lease.LookupPriority, Selector: "mark",
		MarkValue: &lease.Mark, MarkMask: &lease.Mask, Action: "lookup", Table: &lease.Table}
	terminal := inventory.LinuxRuleObservation{Family: "ipv4", Priority: &lease.TerminalPriority, Selector: "mark",
		MarkValue: &lease.Mark, MarkMask: &lease.Mask, Action: "unreachable"}
	if !checkRules([]inventory.LinuxRuleObservation{foreign, lookup, terminal}, lease, "ipv4") ||
		!returnRulesIndependentOfTransport([]inventory.LinuxRuleObservation{foreign, lookup, terminal}, "ipv4", "swy_mesh") {
		t.Fatal("a lookup on another ingress blocked the route proof")
	}
	if returnRulesIndependentOfTransport([]inventory.LinuxRuleObservation{foreign}, "ipv4", "tun2") {
		t.Fatal("an overlapping return lookup was ignored")
	}
	foreign.IngressInterface = lease.Ingress
	if checkRules([]inventory.LinuxRuleObservation{foreign, lookup, terminal}, lease, "ipv4") {
		t.Fatal("an overlapping forward lookup was ignored")
	}
	foreign.IngressInterface, foreign.Table = "tun2", &lease.Table
	if checkRules([]inventory.LinuxRuleObservation{foreign, lookup, terminal}, lease, "ipv4") {
		t.Fatal("a foreign lookup into the leased table was ignored")
	}
}

func TestInspectEgressProgramIsolated(t *testing.T) {
	parent := os.Getenv("SWITCHYARD_EGRESS_PARENT_NS")
	mode := os.Getenv("SWITCHYARD_EGRESS_CASE")
	if parent == "" || mode == "" {
		t.Skip("requires private BIRD network namespace fixture")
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
	var want error
	program := isolatedEgressProgram()
	switch mode {
	case "ready", "different-program", "broken-return", "late-reply-rule":
	case "wrong-namespace":
		ns.Ino++
		want = ErrScope
	case "no-egress":
		program.Routes, program.UnavailableEgresses = nil, nil
		want = ErrScope
	case "missing-terminal", "competing-rule":
		want = ErrGuard
	case "wrong-gateway":
		program.Routes[0].Gateway = netip.MustParseAddr("198.51.100.6")
		want = ErrPath
	case "missing-egress":
		want = ErrPath
	case "live-alternate":
		want = ErrEgressAvailability
	case "interior-v4", "interior-v6", "ambiguous-exact":
		if mode == "ambiguous-exact" {
			clearEgressTestBounds(&program)
		}
		want = ErrPathRange
	case "v1-digest":
		checkLegacyRoutedDigest(t, program, uint64(ns.Dev), ns.Ino)
		return
	default:
		t.Fatal("unknown native egress fixture case")
	}

	if mode == "broken-return" || mode == "late-reply-rule" {
		_, err := InspectProgram(t.Context(), program, uint64(ns.Dev), ns.Ino, unix.RT_TABLE_MAIN)
		if !errors.Is(err, ErrReturnPath) {
			t.Fatalf("the combined preflight did not reject the independent reply fault: %v", err)
		}
	}
	observation, err := InspectEgressProgram(t.Context(), program, uint64(ns.Dev), ns.Ino)
	if want != nil {
		if !errors.Is(err, want) || observation != (RoutedObservation{}) {
			t.Fatalf("%s gave unexpected proof or error: %v", mode, err)
		}
		return
	}
	if err != nil || observation.PairCount != 2 || observation.UnavailableEgresses != 2 || len(observation.Digest) != 64 {
		t.Fatalf("expected both forward and both unavailable proofs: %v", err)
	}
	second, err := InspectEgressProgram(t.Context(), program, uint64(ns.Dev), ns.Ino)
	if err != nil || second != observation {
		t.Fatalf("unchanged route proof varied: %v", err)
	}
	if mode == "different-program" {
		program.Routes[0].RuleID = "same-native-lookup-other-policy"
		second, err = InspectEgressProgram(t.Context(), program, uint64(ns.Dev), ns.Ino)
		if err != nil || second.Digest == observation.Digest {
			t.Fatalf("the egress proof did not bind the complete program: %v", err)
		}
	}
}

func checkLegacyRoutedDigest(t *testing.T, program domain.LinuxRoutedProgram, device, inode uint64) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	proof, err := InspectProgram(t.Context(), program, device, inode, unix.RT_TABLE_MAIN)
	if err != nil {
		t.Fatalf("existing joint path preflight failed with valid routes: %v", err)
	}
	snapshot, err := inspectProgramSnapshot(t.Context(), program, unix.RT_TABLE_MAIN, true)
	if err != nil {
		t.Fatal(err)
	}
	type legacyPair struct {
		Ingress   inventory.LocalInterfaceObservation
		Egress    inventory.LocalInterfaceObservation
		Forward   inventory.LocalRoute
		Return    inventory.LocalRoute
		WireGuard *WireGuardObservation `json:",omitempty"`
	}
	legacy := struct {
		Pairs       []legacyPair
		Rules       []inventory.LinuxRuleObservation
		Unavailable []domain.LinuxUnavailableEgress `json:",omitempty"`
	}{Rules: snapshot.rules, Unavailable: program.UnavailableEgresses}
	for _, pair := range snapshot.pairs {
		legacy.Pairs = append(legacy.Pairs, legacyPair{pair.Ingress, pair.Egress, pair.Forward, *pair.Return, pair.WireGuard})
	}
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	if proof.Digest != hex.EncodeToString(digest[:]) {
		t.Fatal("the existing combined preflight changed its persisted digest")
	}
}

func isolatedEgressProgram() domain.LinuxRoutedProgram {
	route := func(source, lastSource, destination, lastDestination, gateway string) domain.LinuxRouteSelection {
		return domain.LinuxRouteSelection{RuleID: "fixture", Ingress: "lan", Egress: "chosen",
			Source: netip.MustParseAddr(source), SourceLast: netip.MustParseAddr(lastSource), Destination: netip.MustParseAddr(destination),
			DestinationLast: netip.MustParseAddr(lastDestination), Gateway: netip.MustParseAddr(gateway),
			Mark: 18, Mask: 255, Table: 101, LookupPriority: 100, TerminalPriority: 110, MaxPacketBytes: 1400,
			Transport: &domain.LinuxRoutedTransport{Protocol: 17, First: 8443, Last: 8445}}
	}
	alternate := func(gateway string) domain.LinuxUnavailableEgress {
		return domain.LinuxUnavailableEgress{Interface: "fallback", Gateway: netip.MustParseAddr(gateway),
			Mark: 19, Mask: 255, Table: 102, LookupPriority: 120, TerminalPriority: 130}
	}
	return domain.LinuxRoutedProgram{NodeID: "router", NamespaceID: "isolated-egress",
		Routes: []domain.LinuxRouteSelection{
			route("192.0.2.2", "192.0.2.3", "203.0.113.72", "203.0.113.88", "198.51.100.2"),
			route("2001:db8:1::2", "2001:db8:1::3", "2001:db8:80::1", "2001:db8:80::fe", "2001:db8:2::2"),
		},
		UnavailableEgresses: []domain.LinuxUnavailableEgress{alternate("198.51.100.6"), alternate("2001:db8:3::2")},
	}
}

func clearEgressTestBounds(program *domain.LinuxRoutedProgram) {
	for i := range program.Routes {
		program.Routes[i].SourceLast, program.Routes[i].DestinationLast = netip.Addr{}, netip.Addr{}
	}
}

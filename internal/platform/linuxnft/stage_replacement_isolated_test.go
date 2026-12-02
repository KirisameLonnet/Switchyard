//go:build linux && switchyard_isolated_test

package linuxnft

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func TestIsolatedRoutedStageReplacement(t *testing.T) {
	t.Run("legacy", func(t *testing.T) { testIsolatedRoutedStageReplacement(t, false) })
	t.Run("device_policy", func(t *testing.T) { testIsolatedRoutedStageReplacement(t, true) })
}

func testIsolatedRoutedStageReplacement(t *testing.T, scoped bool) {
	t.Helper()
	nft := isolatedNFTCommand(t)
	nft(`add table inet route_fixture
add chain inet route_fixture pre { type filter hook prerouting priority mangle; policy accept; }
add chain inet route_fixture guard { type filter hook forward priority 0; policy accept; }
add chain inet route_fixture managed_pre { comment "switchyard:classified"; }
add chain inet route_fixture managed_guard { comment "switchyard:guarded"; }
add chain inet route_fixture unrelated
add rule inet route_fixture pre jump managed_pre
add rule inet route_fixture guard jump managed_guard
`, "-f", "-")
	defer nft("", "delete", "table", "inet", "route_fixture")
	read := func(chain string) []byte { return nft("", "-j", "--", "list", "chain", "inet", "route_fixture", chain) }
	var namespace unix.Stat_t
	if err := unix.Stat("/proc/self/ns/net", &namespace); err != nil {
		t.Fatal(err)
	}
	lease := func(chain, hook, id string, priority int) BlockLease {
		return BlockLease{TenantID: "tenant-a", NodeID: "router", Namespace: "isolated-router", Device: uint64(namespace.Dev), Inode: namespace.Ino,
			Table: "route_fixture", Chain: chain, HookChain: hook, LeaseID: id, Priority: priority}
	}
	leases := RoutedLease{lease("managed_pre", "pre", "classified", -150), lease("managed_guard", "guard", "guarded", 0)}
	program := domain.LinuxRoutedProgram{NodeID: "router", NamespaceID: "isolated-router", NFTVersion: strings.Fields(string(nft("", "--version")))[1], GuardNextHop: true,
		Prerouting: domain.LinuxRouteChain{"route_fixture", "managed_pre", "classified", routedChainDigest(read("managed_pre"))},
		Forwarding: domain.LinuxRouteChain{"route_fixture", "managed_guard", "guarded", routedChainDigest(read("managed_guard"))}}
	for _, pair := range [][3]string{{"192.0.2.2", "203.0.113.80", "198.51.100.2"}, {"2001:db8:1::2", "2001:db8:80::1", "2001:db8:2::2"}} {
		source := netip.MustParseAddr(pair[0])
		program.ManagedSources = append(program.ManagedSources, domain.LinuxForwardBlock{SubjectID: pair[0], Interface: "lan", Source: netip.PrefixFrom(source, source.BitLen())})
		program.Routes = append(program.Routes, domain.LinuxRouteSelection{SubjectID: pair[0], RuleID: "policy", EgressID: "exit", EgressLeaseID: "scope", Source: source,
			Destination: netip.MustParseAddr(pair[1]), Ingress: "lan", Egress: "chosen", Gateway: netip.MustParseAddr(pair[2]),
			Mark: 18, Mask: 255, Table: 101, LookupPriority: 100, TerminalPriority: 110, MaxPacketBytes: 1500})
	}
	if scoped {
		destinations, err := (domain.LinuxBlockScope{
			SchemaVersion:          domain.LinuxBlockScopeVersion,
			InternetDestinations:   []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
			InternalDestinations:   []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8:1::/64")},
			ManagementDestinations: []netip.Prefix{netip.MustParsePrefix("198.51.100.128/25")},
		}).Canonical()
		if err != nil {
			t.Fatal(err)
		}
		program.DevicePolicy = &domain.LinuxRoutedDevicePolicy{Scope: destinations}
		four, six := uint8(1), uint8(58)
		program.Routes[0].IPProtocol, program.Routes[1].IPProtocol = &four, &six
		invalid := program
		invalid.Routes = slices.Clone(program.Routes)
		invalid.Routes[0].Destination = netip.MustParseAddr("198.51.100.128")
		if _, _, err := compiler.RenderLinuxHostRouteNFT(invalid); err == nil {
			t.Fatal("a scoped route may not classify management traffic")
		}
	}
	const binary = "/usr/bin/nft"
	expiry := time.Now().Add(time.Minute)
	holdID, activeID := strings.Repeat("1", 64), strings.Repeat("2", 64)
	base, err := ObserveRoutedProtection(t.Context(), binary, "tenant-a", leases, program, holdID)
	if err != nil {
		t.Fatalf("observe initial leases: %v", err)
	}
	held, err := ActivateRoutedProtection(t.Context(), binary, "tenant-a", leases, program, base, expiry, holdID)
	if err != nil {
		t.Fatalf("attach initial protection: %v: %s", err, read("managed_guard"))
	}
	installed, err := ActivateRoutedStage(t.Context(), binary, "tenant-a", leases, program, holdID, activeID, held, expiry)
	if err != nil {
		t.Fatalf("activate initial policy: %v: %s %s", err, read("managed_pre"), read("managed_guard"))
	}
	before := ActiveRoutedStagePair(program, activeID)
	classifier := read("managed_pre")
	target := program
	target.ManagedSources, target.Routes = slices.Clone(program.ManagedSources), slices.Clone(program.Routes)
	target.Prerouting.BaseDigest, target.Forwarding.BaseDigest = installed.Prerouting.Digest, installed.Forwarding.Digest
	newRoute := target.Routes[0]
	newRoute.SubjectID, newRoute.Source = "new-role", netip.MustParseAddr("192.0.2.3")
	target.Routes = append(target.Routes, newRoute)
	target.ManagedSources = append(target.ManagedSources, domain.LinuxForwardBlock{SubjectID: "new-role", Interface: "lan", Source: netip.MustParsePrefix("192.0.2.3/32")})
	guard, err := PrepareRoutedStageTransition(t.Context(), binary, "tenant-a", leases, before, target)
	if err != nil || len(guard.Routes) != 2 || len(guard.ManagedSources) != 3 {
		t.Fatalf("native intersection lost the old flows or admitted the new role: %v", err)
	}
	transition := TransitionRoutedStagePair(before, guard, strings.Repeat("3", 64))
	nft("add rule inet route_fixture unrelated counter\n", "-f", "-")
	unrelated := read("unrelated")
	if _, err := ReplaceRoutedStagePair(t.Context(), binary, "tenant-a", leases, before, transition, installed, expiry, true, false); !errors.Is(err, ErrDrift) {
		t.Fatalf("stale protection changed native state: %v", err)
	}
	current, err := ObserveRoutedStagePair(t.Context(), binary, "tenant-a", leases, before)
	if err != nil {
		t.Fatal(err)
	}
	protected, err := ReplaceRoutedStagePair(t.Context(), binary, "tenant-a", leases, before, transition, current, expiry, true, false)
	if err != nil || !bytes.Equal(classifier, read("managed_pre")) || !bytes.Equal(unrelated, read("unrelated")) {
		t.Fatalf("protection changed the classifier or unrelated rules: %v", err)
	}
	active := ActiveRoutedStagePair(target, strings.Repeat("4", 64))
	if _, err := ReplaceRoutedStagePair(t.Context(), binary, "tenant-a", leases, transition, active, protected, time.Now().Add(-time.Second), false, false); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expired activation changed native state: %v", err)
	}
	activated, err := ReplaceRoutedStagePair(t.Context(), binary, "tenant-a", leases, transition, active, protected, expiry, false, false)
	if err != nil {
		t.Fatal(err)
	}
	nft("add rule inet route_fixture managed_guard counter comment \"fixture-foreign\"\n", "-f", "-")
	if _, err := ReplaceRoutedStagePair(t.Context(), binary, "tenant-a", leases, active, transition, activated, time.Time{}, false, true); !errors.Is(err, ErrDrift) {
		t.Fatalf("inverse overwrote an external rule: %v", err)
	}
	var raw struct {
		Nftables []struct {
			Rule *struct {
				Comment string
				Handle  uint64
			}
		}
	}
	if err := json.Unmarshal(read("managed_guard"), &raw); err != nil {
		t.Fatal(err)
	}
	var handle uint64
	for _, entry := range raw.Nftables {
		if entry.Rule != nil && entry.Rule.Comment == "fixture-foreign" {
			handle = entry.Rule.Handle
		}
	}
	if handle == 0 {
		t.Fatal("missing fixture's exact external handle")
	}
	nft("delete rule inet route_fixture managed_guard handle "+strconv.FormatUint(handle, 10)+"\n", "-f", "-")
	owned, err := ObserveRoutedStagePair(t.Context(), binary, "tenant-a", leases, active)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := ReplaceRoutedStagePair(t.Context(), binary, "tenant-a", leases, active, transition, owned, time.Time{}, false, true)
	if err != nil || !restored.Prerouting.Installed || !restored.Forwarding.Installed || !bytes.Equal(unrelated, read("unrelated")) {
		t.Fatalf("signed inverse target was not fully restored: %v", err)
	}
	if scoped {
		testIsolatedScopedWithdrawal(t, binary, leases, read, unrelated, transition, active, restored, expiry)
	}
	t.Log("private kernel proved labeled policy intersection, unchanged classifier during protection, atomic replacement, expiry/stale rejection and an ownership-checked inverse; packets and agent authorization are outside this test")
}

func testIsolatedScopedWithdrawal(t *testing.T, binary string, leases RoutedLease, read func(string) []byte, unrelated []byte,
	transition, active RoutedStagePair, installed RoutedNFTObservation, expiry time.Time,
) {
	t.Helper()
	apply := func(before, after RoutedStagePair, state RoutedNFTObservation, protection bool) RoutedNFTObservation {
		t.Helper()
		applied, err := ReplaceRoutedStagePair(t.Context(), binary, "tenant-a", leases, before, after, state, expiry, protection, false)
		if err != nil || !applied.Prerouting.Installed || !applied.Forwarding.Installed {
			t.Fatalf("could not apply scoped policy: %v", err)
		}
		return applied
	}
	installed = apply(transition, active, installed, false)
	original := active.Prerouting
	withdraw := original
	withdraw.ManagedSources, withdraw.Routes = nil, nil
	withdraw.Prerouting.BaseDigest, withdraw.Forwarding.BaseDigest = installed.Prerouting.Digest, installed.Forwarding.Digest
	withdraw.DevicePolicy = &domain.LinuxRoutedDevicePolicy{Scope: original.DevicePolicy.Scope, WithdrawalOf: strings.Repeat("5", 64)}
	if _, err := PrepareRoutedStageTransition(t.Context(), binary, "tenant-a", leases, active, withdraw); !errors.Is(err, ErrDrift) {
		t.Fatalf("withdrawal accepted the wrong predecessor: %v", err)
	}
	withdraw.DevicePolicy.WithdrawalOf = compiler.LinuxRoutedProgramDigest(original)
	guard, err := PrepareRoutedStageTransition(t.Context(), binary, "tenant-a", leases, active, withdraw)
	if err != nil || len(guard.ManagedSources) != len(original.ManagedSources) || len(guard.Routes) != 0 {
		t.Fatalf("withdrawing the last device released ownership before activation: %v", err)
	}
	hold := TransitionRoutedStagePair(active, guard, strings.Repeat("6", 64))
	protected := apply(active, hold, installed, true)
	neutral := ActiveRoutedStagePair(withdraw, strings.Repeat("7", 64))
	cleared := apply(hold, neutral, protected, false)
	if !bytes.Equal(unrelated, read("unrelated")) {
		t.Fatal("withdrawal changed an unrelated rule")
	}
	for _, chain := range []string{"managed_pre", "managed_guard"} {
		rules, err := readRoutedRules(read(chain))
		if err != nil || len(rules) != 0 {
			t.Fatalf("withdrawal did not restore empty %s: %v", chain, err)
		}
	}
	block := original
	block.Prerouting.BaseDigest, block.Forwarding.BaseDigest = cleared.Prerouting.Digest, cleared.Forwarding.Digest
	block.ManagedSources, block.Routes = block.ManagedSources[:1], nil
	nextGuard, err := PrepareRoutedStageTransition(t.Context(), binary, "tenant-a", leases, neutral, block)
	if err != nil {
		t.Fatal(err)
	}
	nextHold := TransitionRoutedStagePair(neutral, nextGuard, strings.Repeat("8", 64))
	protected = apply(neutral, nextHold, cleared, true)
	apply(nextHold, ActiveRoutedStagePair(block, strings.Repeat("9", 64)), protected, false)
	if !bytes.Equal(unrelated, read("unrelated")) {
		t.Fatal("rebind changed an unrelated rule")
	}
	t.Log("scoped IPv4 and IPv6 rules read back unchanged, exact predecessor was required, and withdrawal cleared both leases before rebinding")
}

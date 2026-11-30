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

	"switchyard/internal/domain"
)

func TestIsolatedRoutedStageReplacement(t *testing.T) {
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
	const binary = "/usr/bin/nft"
	expiry := time.Now().Add(time.Minute)
	holdID, activeID := strings.Repeat("1", 64), strings.Repeat("2", 64)
	base, err := ObserveRoutedProtection(t.Context(), binary, "tenant-a", leases, program, holdID)
	if err != nil {
		t.Fatal(err)
	}
	held, err := ActivateRoutedProtection(t.Context(), binary, "tenant-a", leases, program, base, expiry, holdID)
	if err != nil {
		t.Fatal(err)
	}
	installed, err := ActivateRoutedStage(t.Context(), binary, "tenant-a", leases, program, holdID, activeID, held, expiry)
	if err != nil {
		t.Fatal(err)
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
	t.Log("private kernel proved labeled policy intersection, unchanged classifier during protection, atomic replacement, expiry/stale rejection and an ownership-checked inverse; packets and agent authorization are outside this test")
}

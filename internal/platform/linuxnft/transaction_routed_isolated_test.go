//go:build linux && switchyard_isolated_test

package linuxnft

import (
	"bytes"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
)

func TestIsolatedRoutedGeneration(t *testing.T) {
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
	readChain := func(chain string) []byte {
		return nft("", "-j", "--", "list", "chain", "inet", "route_fixture", chain)
	}
	var ns unix.Stat_t
	if err := unix.Stat("/proc/self/ns/net", &ns); err != nil {
		t.Fatal(err)
	}
	lease := func(chain, hook, id string, priority int) BlockLease {
		return BlockLease{TenantID: "tenant-a", NodeID: "router", Namespace: "isolated-router", Device: uint64(ns.Dev), Inode: ns.Ino,
			Table: "route_fixture", Chain: chain, HookChain: hook, LeaseID: id, Priority: priority}
	}
	leases := RoutedLease{Prerouting: lease("managed_pre", "pre", "classified", -150), Forwarding: lease("managed_guard", "guard", "guarded", 0)}
	p := domain.LinuxRoutedProgram{NodeID: "router", NamespaceID: "isolated-router", NFTVersion: strings.Fields(string(nft("", "--version")))[1], GuardNextHop: true,
		Prerouting: domain.LinuxRouteChain{Table: "route_fixture", Chain: "managed_pre", LeaseID: "classified", BaseDigest: routedChainDigest(readChain("managed_pre"))},
		Forwarding: domain.LinuxRouteChain{Table: "route_fixture", Chain: "managed_guard", LeaseID: "guarded", BaseDigest: routedChainDigest(readChain("managed_guard"))}}
	selections := [][4]string{
		{"192.0.2.2/32", "203.0.113.80", "198.51.100.2", "route-four"},
		{"2001:db8:1::2/128", "2001:db8:80::1", "2001:db8:2::2", "route-six"},
	}
	for _, entry := range selections {
		source := netip.MustParsePrefix(entry[0])
		p.ManagedSources = append(p.ManagedSources, domain.LinuxForwardBlock{SubjectID: entry[3], Interface: "lan", Source: source})
		p.Routes = append(p.Routes, domain.LinuxRouteSelection{
			SubjectID: entry[3], RuleID: "rule", EgressID: "exit", EgressLeaseID: entry[3], Source: source.Addr(),
			Destination: netip.MustParseAddr(entry[1]), Ingress: "lan", Egress: "chosen", Gateway: netip.MustParseAddr(entry[2]),
			Mark: 0x12, Mask: 0xff, Table: 101, LookupPriority: 100, TerminalPriority: 110, MaxPacketBytes: 1500,
		})
	}
	nftPath := "/usr/bin/nft"
	expiry := time.Now().Add(time.Minute)
	observe := func() RoutedNFTObservation {
		t.Helper()
		state, err := ObserveRouted(t.Context(), nftPath, "tenant-a", leases, p)
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
	base := observe()
	if _, err := ActivateRoutedPrerouting(t.Context(), nftPath, "tenant-a", leases, p, base, base.Forwarding.Digest, expiry); !errors.Is(err, ErrDrift) {
		t.Fatalf("ingress classification without confirmed forwarding: %v", err)
	}
	nft("add rule inet route_fixture unrelated ip saddr 203.0.113.33 drop\n", "-f", "-")
	untouched := readChain("unrelated")
	if _, err := ActivateRoutedForwarding(t.Context(), nftPath, "tenant-a", leases, p, base, expiry); !errors.Is(err, ErrDrift) {
		t.Fatalf("stale forward writer did not encounter native generation CAS: %v", err)
	}
	current := observe()
	if current.Prerouting != base.Prerouting || current.Forwarding != base.Forwarding {
		t.Fatal("the stale writer affected a leased chain")
	}
	guard, err := ActivateRoutedForwarding(t.Context(), nftPath, "tenant-a", leases, p, current, expiry)
	if err != nil || !guard.Forwarding.Installed || guard.Prerouting != base.Prerouting || !bytes.Equal(untouched, readChain("unrelated")) {
		t.Fatalf("forward guard was not read back before the classifier: %v: %s", err, readChain("managed_guard"))
	}
	nft("add rule inet route_fixture unrelated ip6 saddr 2001:db8:40::1 drop\n", "-f", "-")
	untouched = readChain("unrelated")
	if _, err := ActivateRoutedPrerouting(t.Context(), nftPath, "tenant-a", leases, p, guard, guard.Forwarding.Digest, expiry); !errors.Is(err, ErrDrift) {
		t.Fatalf("stale ingress writer did not encounter native generation CAS: %v", err)
	}
	current = observe()
	if current.Prerouting != base.Prerouting || current.Forwarding != guard.Forwarding {
		t.Fatal("a stale ingress writer affected an owned chain")
	}
	active, err := ActivateRoutedPrerouting(t.Context(), nftPath, "tenant-a", leases, p, current, guard.Forwarding.Digest, expiry)
	if err != nil || !active.Prerouting.Installed || active.Forwarding != guard.Forwarding || !bytes.Equal(untouched, readChain("unrelated")) {
		t.Fatalf("routed classifier was not read back or modified unrelated rules: %v: %s", err, readChain("managed_pre"))
	}
	t.Log("both routed native transactions rejected stale generations, kept unrelated rules unchanged, and read back exact IPv4/IPv6 rules")
}

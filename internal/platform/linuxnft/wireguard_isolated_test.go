//go:build linux && switchyard_isolated_test

package linuxnft

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxroute"
)

func TestIsolatedDirectWireGuardProgram(t *testing.T) {
	mode := os.Getenv("SWY_WG_NATIVE")
	if mode == "" {
		t.Skip("requires the isolated Alpine WireGuard fixture")
	}
	if os.Geteuid() != 0 {
		t.Fatal("wrong guest identity")
	}
	choice := strings.HasPrefix(mode, "choice-")
	links, err := os.ReadDir("/sys/class/net")
	names := make([]string, 0, len(links))
	for _, link := range links {
		names = append(names, link.Name())
	}
	expectedLinks := []string{"edge-in", "lo", "swy-private", "transit-a"}
	if mode == "stage" || choice {
		expectedLinks = append([]string{"control-node"}, expectedLinks...)
	}
	if choice {
		expectedLinks = append(expectedLinks, "swy-standby", "transit-c")
		slices.Sort(expectedLinks)
	}
	if err != nil || !reflect.DeepEqual(names, expectedLinks) {
		t.Fatalf("wrong isolated forwarding namespace: %v, %v", names, err)
	}
	var ns unix.Stat_t
	if err := unix.Stat("/proc/self/ns/net", &ns); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	nft, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal(err)
	}
	const tenant = "tenant-a"
	const node = "wg-node"
	const namespace = "wg-data"
	const table = "wg_routed"
	lease := func(chain, hook, id string, priority int) BlockLease {
		return BlockLease{TenantID: tenant, NodeID: node, Namespace: namespace, Device: uint64(ns.Dev), Inode: ns.Ino,
			Table: table, Chain: chain, HookChain: hook, LeaseID: id, Priority: priority}
	}
	leases := RoutedLease{Prerouting: lease("managed_pre", "pre", "classifier", -150), Forwarding: lease("managed_guard", "guard", "forwarding", 0)}
	const file = "/run/wg-installed-program.json"
	var program domain.LinuxRoutedProgram

	if mode == "install" || mode == "stage" || mode == "choice-primary" {
		base := []byte(`add table inet wg_routed
add chain inet wg_routed pre { type filter hook prerouting priority mangle; policy accept; }
add chain inet wg_routed guard { type filter hook forward priority 0; policy accept; }
add chain inet wg_routed managed_pre { comment "switchyard:classifier"; }
add chain inet wg_routed managed_guard { comment "switchyard:forwarding"; }
add rule inet wg_routed pre jump managed_pre
add rule inet wg_routed guard jump managed_guard
`)
		if _, err := runNFT(ctx, nft, base, "-f", "-"); err != nil {
			t.Fatal(err)
		}
	}
	switch mode {
	case "install", "stage", "choice-primary", "choice-standby", "choice-blocked", "choice-return":
		program = nativeWireGuardFixtureProgram(t, nft, leases)
		var candidates []domain.LinuxRouteSelection
		if choice {
			candidates = arrangeNativeWireGuardChoice(t, &program, leases, mode)
		}
		paths, err := linuxroute.InspectProgram(ctx, program, uint64(ns.Dev), ns.Ino, unix.RT_TABLE_MAIN)
		if err != nil {
			t.Fatalf("inspect actual node program: %v", err)
		}
		requireWireGuardEgress(t, program, uint64(ns.Dev), ns.Ino, mode, nil)
		program = compileNativeWireGuardFixture(t, program, tenant, paths.Digest, candidates)
		if _, err := PrepareRouted(ctx, nft, tenant, leases, program); err != nil {
			t.Fatalf("prepare actual WireGuard chains: %v", err)
		}
		if choice {
			return
		}
		before, err := ObserveRouted(ctx, nft, tenant, leases, program)
		if err != nil || before.Forwarding.Installed || before.Prerouting.Installed {
			t.Fatalf("unexpected leased chain baseline: %+v (%v)", before, err)
		}
		if mode == "stage" {
			return
		}
		expires := time.Now().Add(time.Minute)
		guard, err := ActivateRoutedForwarding(ctx, nft, tenant, leases, program, before, expires)
		if err != nil || !guard.Forwarding.Installed || guard.Prerouting.Installed {
			t.Fatalf("native nft did not install the forward guard first: %+v (%v)", guard, err)
		}
		active, err := ActivateRoutedPrerouting(ctx, nft, tenant, leases, program, guard, guard.Forwarding.Digest, expires)
		if err != nil || !active.Prerouting.Installed || active.Forwarding != guard.Forwarding {
			t.Fatalf("native nft did not install the matching classifier: %+v (%v)", active, err)
		}
		raw, err := json.Marshal(program)
		if err != nil || os.WriteFile(file, raw, 0600) != nil {
			t.Fatal("persist fixture program")
		}
	case "gateway", "peer", "interior", "verify":
		data, err := os.ReadFile(file)
		if err != nil || json.Unmarshal(data, &program) != nil {
			t.Fatalf("read installed native test program: %v", err)
		}
		native, err := ObserveRouted(ctx, nft, tenant, leases, program)
		if err != nil || !native.Prerouting.Installed || !native.Forwarding.Installed {
			t.Fatalf("external route or peer change overwrote product rules: %+v (%v)", native, err)
		}
		obs, err := linuxroute.InspectProgram(ctx, program, uint64(ns.Dev), ns.Ino, unix.RT_TABLE_MAIN)
		expected := map[string]error{"gateway": linuxroute.ErrDirectWireGuardPath, "peer": linuxroute.ErrWireGuardPeer, "interior": linuxroute.ErrWireGuardRange}[mode]
		if !errors.Is(err, expected) || expected == nil && obs.PairCount != 2 {
			t.Fatalf("unexpected %s native path: %+v (%v)", mode, obs, err)
		}
		requireWireGuardEgress(t, program, uint64(ns.Dev), ns.Ino, mode, expected)
	default:
		t.Fatalf("unknown native test mode %s", mode)
	}
}

func requireWireGuardEgress(t *testing.T, program domain.LinuxRoutedProgram, device, inode uint64, mode string, expected error) {
	t.Helper()
	egress, err := linuxroute.InspectEgressProgram(t.Context(), program, device, inode)
	if !errors.Is(err, expected) {
		t.Fatalf("native PrepareEgress WireGuard %s: %v", mode, err)
	}
	if expected != nil {
		if egress != (linuxroute.RoutedObservation{}) {
			t.Fatal("a failed native WireGuard preflight returned a proof")
		}
	} else if len(egress.Digest) != 64 || egress.PairCount != len(program.Routes) ||
		egress.UnavailableEgresses != len(program.UnavailableEgresses) {
		t.Fatal("the measured WireGuard egress did not cover the native program")
	}
	t.Logf("native PrepareEgress WireGuard %s confirmed its expected outcome", mode)
}

func nativeWireGuardFixtureProgram(t *testing.T, nft string, leases RoutedLease) domain.LinuxRoutedProgram {
	t.Helper()
	ctx := t.Context()
	version, err := runNFT(ctx, nft, nil, "--version")
	if err != nil || len(strings.Fields(string(version))) < 2 {
		t.Fatal("read native nft version")
	}
	chain := func(lease BlockLease) domain.LinuxRouteChain {
		raw, err := listRoutedChain(ctx, nft, lease)
		if err != nil {
			t.Fatal(err)
		}
		return domain.LinuxRouteChain{Table: lease.Table, Chain: lease.Chain, LeaseID: lease.LeaseID, BaseDigest: routedChainDigest(raw)}
	}
	bounded := os.Getenv("SWY_WG_COMPILE_INTERVAL") == "1"
	destinations := []netip.Prefix{netip.MustParsePrefix("203.0.113.80/32"), netip.MustParsePrefix("2001:db8:80::1/128")}
	if bounded {
		destinations = []netip.Prefix{netip.MustParsePrefix("203.0.113.80/30"), netip.MustParsePrefix("2001:db8:80::/126")}
	}
	tunnel := readNativeWireGuardFixturePeer(t, leases, "swy-private", os.Getenv("SWY_WG_PEER_DIGEST"), "/run/wg-remote-live.json", destinations)
	p := domain.LinuxRoutedProgram{NodeID: leases.Prerouting.NodeID, NamespaceID: leases.Prerouting.Namespace,
		NFTVersion: strings.Fields(string(version))[1], GuardNextHop: true, Prerouting: chain(leases.Prerouting), Forwarding: chain(leases.Forwarding)}
	for i, row := range [][2]string{{"role-four", "192.0.2.42/32"}, {"role-six", "2001:db8:1::42/128"}} {
		source, destination := netip.MustParsePrefix(row[1]), destinations[i]
		if bounded {
			source = netip.PrefixFrom(source.Addr(), source.Bits()-1)
		}
		p.ManagedSources = append(p.ManagedSources, domain.LinuxForwardBlock{SubjectID: row[0], Interface: "edge-in", Source: source})
		route := domain.LinuxRouteSelection{SubjectID: row[0], RuleID: "udp-route", EgressID: "wireguard",
			EgressLeaseID: "wg-egress", Source: source.Addr(), Destination: destination.Addr(), Ingress: "edge-in",
			Egress: tunnel.Local.Interface, WireGuard: tunnel, Mark: 82, Mask: 255, Table: 99, LookupPriority: 1100, TerminalPriority: 1101,
			MaxPacketBytes: 1420, Transport: &domain.LinuxRoutedTransport{Protocol: 17, First: 4443, Last: 4443}}
		if bounded {
			route.SourceLast, route.DestinationLast = domain.LastPrefixAddress(source), domain.LastPrefixAddress(destination)
			route.WireGuardPrefix = destination
		}
		p.Routes = append(p.Routes, route)
	}
	return p
}

func readNativeWireGuardFixturePeer(t *testing.T, leases RoutedLease, name, peerDigest, remoteFile string, destinations []netip.Prefix) *domain.LinuxWireGuardPath {
	t.Helper()
	local, err := linuxroute.ObserveWireGuard(t.Context(), linuxroute.WireGuardProbe{
		Device: leases.Prerouting.Device, Inode: leases.Prerouting.Inode, Interface: name, PeerDigest: peerDigest, Destinations: destinations,
	})
	if err != nil {
		t.Fatal(err)
	}
	var remote linuxroute.WireGuardObservation
	raw, err := os.ReadFile(remoteFile)
	if err != nil || json.Unmarshal(raw, &remote) != nil {
		t.Fatalf("read actual peer observation: %v", err)
	}
	peer := func(actual linuxroute.WireGuardObservation) domain.LinuxWireGuardPeer {
		return domain.LinuxWireGuardPeer{Interface: actual.Interface, LocalKeyDigest: actual.LocalDigest, PeerKeyDigest: actual.PeerDigest,
			Endpoint: actual.Endpoint, MTU: actual.MTU, AllowedIPs: actual.Allowed}
	}
	return &domain.LinuxWireGuardPath{Local: peer(local), Remote: peer(remote), RouteProtocol: "static"}
}

func arrangeNativeWireGuardChoice(t *testing.T, program *domain.LinuxRoutedProgram, leases RoutedLease, mode string) []domain.LinuxRouteSelection {
	t.Helper()
	primary := program.Routes
	standby := slices.Clone(primary)
	tunnel := readNativeWireGuardFixturePeer(t, leases, "swy-standby", os.Getenv("SWY_WG_STANDBY_DIGEST"), "/run/wg-standby-remote.json",
		[]netip.Prefix{primary[0].WireGuardPrefix, primary[1].WireGuardPrefix})
	for i := range standby {
		route := &standby[i]
		route.EgressID, route.EgressLeaseID, route.Egress, route.WireGuard = "standby", "wg-standby", tunnel.Local.Interface, tunnel
		route.Mark, route.Table, route.LookupPriority, route.TerminalPriority = 83, 100, 1200, 1201
	}
	skip := func(routes []domain.LinuxRouteSelection) {
		for _, route := range routes {
			family := domain.PathIPv4
			if route.Source.Is6() {
				family = domain.PathIPv6
			}
			program.UnavailableEgresses = append(program.UnavailableEgresses, domain.LinuxUnavailableEgress{EgressID: route.EgressID,
				LeaseID: route.EgressLeaseID, Interface: route.Egress, Mark: route.Mark, Mask: route.Mask, Table: route.Table,
				LookupPriority: route.LookupPriority, TerminalPriority: route.TerminalPriority, Family: family, WireGuard: &route.WireGuard.Local})
		}
	}
	switch mode {
	case "choice-standby":
		skip(primary)
		program.Routes = standby
	case "choice-blocked":
		skip(standby)
		skip(primary)
		program.Routes = []domain.LinuxRouteSelection{}
	}
	return append(slices.Clone(primary), standby...)
}

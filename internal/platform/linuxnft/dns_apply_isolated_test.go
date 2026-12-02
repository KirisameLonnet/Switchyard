//go:build linux && switchyard_isolated_test

package linuxnft

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func TestIsolatedLinuxDNSPublication(t *testing.T) {
	parent := os.Getenv("SWITCHYARD_ISOLATED_PARENT_NET")
	if parent == "" {
		t.Skip("requires a different isolated Linux network namespace")
	}
	current, nsErr := os.Readlink("/proc/self/ns/net")
	interfaces, ifErr := net.Interfaces()
	if os.Geteuid() != 0 || nsErr != nil || current == parent || ifErr != nil ||
		len(interfaces) != 1 || interfaces[0].Name != "lo" {
		t.Fatal("expected a root-owned isolated namespace with loopback only")
	}
	nft := func(input string, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "nft", args...)
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("isolated nft command: %v: %s", err, out)
		}
		return out
	}
	if len(bytes.TrimSpace(nft("", "list", "ruleset"))) != 0 {
		t.Fatal("expected an empty isolated nftables ruleset")
	}
	command := func(program string, args ...string) string {
		t.Helper()
		output, err := exec.CommandContext(t.Context(), program, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v %s", program, args, err, output)
		}
		return string(output)
	}
	command("ip", "link", "set", "lo", "up")
	nft(`add table inet switchyard_dns_test
add chain inet switchyard_dns_test untouched
add chain inet switchyard_dns_test router_hook { type filter hook prerouting priority 0; policy accept; }
add chain inet switchyard_dns_test router_owned { comment "switchyard:route-prerouting"; }
add rule inet switchyard_dns_test router_hook jump router_owned
add chain inet switchyard_dns_test forward_hook { type filter hook forward priority 0; policy accept; }
add chain inet switchyard_dns_test forward_owned { comment "switchyard:route-forwarding"; }
add rule inet switchyard_dns_test forward_hook jump forward_owned
`, "-f", "-")
	nftPath, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal(err)
	}
	dnsmasq, err := exec.LookPath("dnsmasq")
	if err != nil {
		t.Fatal(err)
	}
	version := strings.TrimPrefix(strings.Fields(command(nftPath, "--version"))[1], "v")
	var namespace unix.Stat_t
	if err := unix.Stat("/proc/self/ns/net", &namespace); err != nil {
		t.Fatal(err)
	}
	profile := LinuxDNSProfile{Directory: t.TempDir(), DnsmasqPath: dnsmasq, NFTPath: nftPath, NFTVersion: version, Table: "switchyard_dns_test",
		Chain: "router_owned", HookChain: "router_hook", LeaseID: "route-prerouting", IngressInterface: "lo",
		NamespaceDevice: uint64(namespace.Dev), NamespaceInode: namespace.Ino}
	scope := domain.DNSResolverScope{Node: domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "linux-router", NamespaceID: "isolated"},
		IngressPointID: "lan", ResolverID: "managed-lan", Generation: 1}
	group := func(revision uint64, included, excluded string) domain.DNSDomainGroup {
		t.Helper()
		draft := domain.DNSDomainGroup{Version: domain.DNSGroupVersion{TenantID: "tenant", LibraryID: "main", GroupID: "sites", Revision: revision},
			Include: []domain.DNSDomainPattern{{Kind: domain.DNSSuffix, Name: included}},
			Exclude: []domain.DNSDomainPattern{{Kind: domain.DNSSuffix, Name: excluded}}}
		matcher, err := compiler.NewDNSDomainMatcher(draft)
		if err != nil {
			t.Fatal(err)
		}
		return matcher.Group()
	}
	base := []byte(fmt.Sprintf("port=15351\ninterface=lo\nbind-interfaces\nno-resolv\nno-hosts\ncache-size=0\nuser=root\ngroup=root\nlog-facility=-\nserver=127.0.0.1#15352\npid-file=%s/%s\nconf-file=%s/%s\n",
		profile.Directory, linuxDNSPIDFile, profile.Directory, linuxDNSFragmentFile))
	for file, content := range map[string][]byte{linuxDNSBaseFile: base, linuxDNSFragmentFile: LinuxDNSUnboundInclude(scope)} {
		if err := os.WriteFile(filepath.Join(profile.Directory, file), content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	upstream := exec.Command(dnsmasq, "--keep-in-foreground", "--conf-file=/dev/null", "--port=15352", "--no-resolv", "--no-hosts",
		"--user=root", "--group=root", "--bind-interfaces", "--listen-address=127.0.0.1", "--pid-file=", "--local-ttl=60",
		"--host-record=alpha.example.test,192.0.2.10,2001:db8::10", "--host-record=skip.alpha.example.test,192.0.2.11",
		"--host-record=beta.example.test,192.0.2.20,2001:db8::20", "--host-record=skip.beta.example.test,192.0.2.21")
	if err := upstream.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = upstream.Process.Signal(unix.SIGTERM); _ = upstream.Wait() })
	var managed *exec.Cmd
	var diagnostics bytes.Buffer
	restart := func(ctx context.Context, p LinuxDNSProfile, oldPID int) error {
		if managed != nil {
			if oldPID != managed.Process.Pid || p != profile {
				return fmt.Errorf("incorrect supervised resolver pid or profile")
			}
			_ = managed.Process.Signal(unix.SIGTERM)
			_ = managed.Wait()
		}
		managed = exec.Command(p.DnsmasqPath, "--keep-in-foreground", "--conf-file="+filepath.Join(p.Directory, linuxDNSBaseFile))
		managed.Stderr = &diagnostics
		if err := managed.Start(); err != nil {
			return err
		}
		timer := time.NewTicker(10 * time.Millisecond)
		defer timer.Stop()
		deadline := time.NewTimer(time.Second)
		defer deadline.Stop()
		for {
			pid, _ := os.ReadFile(filepath.Join(p.Directory, linuxDNSPIDFile))
			if strings.TrimSpace(string(pid)) == fmt.Sprint(managed.Process.Pid) {
				return nil
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-deadline.C:
				return fmt.Errorf("resolver never wrote its pidfile")
			case <-timer.C:
			}
		}
	}
	t.Cleanup(func() {
		if managed != nil {
			_ = managed.Process.Signal(unix.SIGTERM)
			_ = managed.Wait()
		}
		if t.Failed() {
			t.Log(diagnostics.String())
		}
	})
	// Start after the profile files' ctime is outside kernel tick uncertainty.
	time.Sleep(25 * time.Millisecond)
	if err := restart(t.Context(), profile, 0); err != nil {
		t.Fatal(err)
	}
	unrelated := nft("", "-j", "list", "chain", "inet", profile.Table, "untouched")
	ask := func(name, family, want string) {
		t.Helper()
		if got := strings.TrimSpace(command("dig", "@127.0.0.1", "-p", "15351", name, family, "+short", "+tries=1", "+time=1")); got != want {
			t.Fatalf("DNS answer for %s %s: got %q, want %q", name, family, got, want)
		}
	}
	apply := func(previous *LinuxDNSPlan, scope domain.DNSResolverScope, group domain.DNSDomainGroup) LinuxDNSPlan {
		t.Helper()
		plan, err := CompileLinuxDNSPlan(scope, profile.Table, 9*time.Second, []domain.DNSDomainGroup{group})
		if err != nil {
			t.Fatal(err)
		}
		baseline := nft("", "-j", "-t", "list", "table", "inet", profile.Table)
		prepared, err := PrepareLinuxDNS(t.Context(), profile, previous, plan)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(baseline, nft("", "-j", "-t", "list", "table", "inet", profile.Table)) {
			t.Fatal("native prepare altered the table")
		}
		if err := ApplyLinuxDNS(t.Context(), profile, previous, plan, prepared, restart); err != nil {
			t.Fatal(err)
		}
		if err := ApplyLinuxDNS(t.Context(), profile, previous, plan, prepared, restart); err != nil {
			t.Fatalf("confirmed candidate did not replay: %v", err)
		}
		return plan
	}
	check := func(plan LinuxDNSPlan, addresses ...string) {
		t.Helper()
		sets, err := ObserveLinuxDNS(t.Context(), profile, plan, 1)
		if err != nil || len(sets) != 2 {
			t.Fatalf("could not observe both owned address families: %v %v", sets, err)
		}
		for _, set := range sets {
			if set.Expiry != domain.DNSExpiryFixed {
				t.Fatalf("unexpected expiry semantics: %v", set.Expiry)
			}
			if len(addresses) == 0 {
				if len(set.Members) != 0 {
					t.Fatalf("unexpected %s membership %v", set.Key.Family, set.Members)
				}
				continue
			}
			expected := addresses[0]
			if set.Key.Family == domain.PathIPv6 {
				expected = addresses[1]
			}
			if len(set.Members) != 1 || set.Members[0].Address.String() != expected || set.Members[0].ExpiresAt.After(set.ObservedAt.Add(plan.timeout)) {
				t.Fatalf("unexpected %s membership %v", set.Key.Family, set.Members)
			}
		}
	}
	first := apply(nil, scope, group(1, "alpha.example.test", "skip.alpha.example.test"))
	ask("alpha.example.test", "A", "192.0.2.10")
	ask("alpha.example.test", "AAAA", "2001:db8::10")
	ask("skip.alpha.example.test", "A", "192.0.2.11")
	check(first, "192.0.2.10", "2001:db8::10")
	t.Log("first generation acquired A/AAAA and excluded subtree remained outside the policy sets")
	scope.Generation++
	second := apply(&first, scope, group(2, "beta.example.test", "skip.beta.example.test"))
	check(second)
	ask("alpha.example.test", "A", "192.0.2.10")
	check(second)
	ask("beta.example.test", "A", "192.0.2.20")
	ask("beta.example.test", "AAAA", "2001:db8::20")
	check(second, "192.0.2.20", "2001:db8::20")
	time.Sleep(10 * time.Second)
	check(second)
	t.Log("the new generation acquired new addresses and expired them at 9 seconds while DNS answers use a 60-second TTL")
	if err := RollbackLinuxDNS(t.Context(), profile, &first, second, restart); err != nil {
		t.Fatalf("cannot restore the previous generation: %v", err)
	}
	ask("alpha.example.test", "A", "192.0.2.10")
	ask("alpha.example.test", "AAAA", "2001:db8::10")
	check(first, "192.0.2.10", "2001:db8::10")
	if rules := string(nft("", "-j", "-t", "list", "table", "inet", profile.Table)); strings.Contains(rules, second.sets[0].Name) {
		t.Fatal("rollback left a set from the replaced version")
	}
	prepared, err := PrepareLinuxDNS(t.Context(), profile, &first, second)
	if err != nil {
		t.Fatal(err)
	}
	injected := errors.New("dedicated supervisor did not accept the candidate restart")
	failedOnce := false
	fallibleRestart := func(ctx context.Context, p LinuxDNSProfile, oldPID int) error {
		if !failedOnce {
			failedOnce = true
			return injected
		}
		return restart(ctx, p, oldPID)
	}
	if err := ApplyLinuxDNS(t.Context(), profile, &first, second, prepared, fallibleRestart); !errors.Is(err, injected) {
		t.Fatalf("the original restart failure was not returned: %v", err)
	}
	ask("alpha.example.test", "A", "192.0.2.10")
	ask("alpha.example.test", "AAAA", "2001:db8::10")
	check(first, "192.0.2.10", "2001:db8::10")
	if rules := string(nft("", "-j", "-t", "list", "table", "inet", profile.Table)); strings.Contains(rules, second.sets[0].Name) {
		t.Fatal("failed restart left a set from the unsuccessful candidate")
	}
	currentBase, err := os.ReadFile(filepath.Join(profile.Directory, linuxDNSBaseFile))
	if err != nil || !bytes.Equal(base, currentBase) || upstream.Process.Signal(unix.Signal(0)) != nil ||
		!bytes.Equal(unrelated, nft("", "-j", "list", "chain", "inet", profile.Table, "untouched")) {
		t.Fatal("application or rollback changed the existing upstream process, base profile, or unrelated chain")
	}
	t.Log("rollback restored generation 1 while preserving the existing upstream resolver, profile and unrelated nftables chain")
	t.Log("failed restart restored the prior resolver and removed only the inactive candidate sets")

	prerouting := profile.blockLease()
	prerouting.TenantID, prerouting.NodeID, prerouting.Namespace = scope.Node.TenantID, scope.Node.NodeID, scope.Node.NamespaceID
	forwarding := prerouting
	forwarding.Chain, forwarding.HookChain, forwarding.LeaseID = "forward_owned", "forward_hook", "route-forwarding"
	leases := RoutedLease{Prerouting: prerouting, Forwarding: forwarding}
	chain := func(lease BlockLease) domain.LinuxRouteChain {
		return domain.LinuxRouteChain{Table: lease.Table, Chain: lease.Chain, LeaseID: lease.LeaseID,
			BaseDigest: routedChainDigest(nft("", "-j", "list", "chain", "inet", lease.Table, lease.Chain))}
	}
	program := domain.LinuxRoutedProgram{NodeID: scope.Node.NodeID, NamespaceID: scope.Node.NamespaceID, NFTVersion: profile.NFTVersion,
		GuardNextHop: true, Prerouting: chain(prerouting), Forwarding: chain(forwarding)}
	for _, set := range second.Sets() {
		src, dst, gateway := netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.20"), netip.MustParseAddr("198.51.100.2")
		if set.Key.Family == domain.PathIPv6 {
			src, dst, gateway = netip.MustParseAddr("2001:db8:1::2"), netip.MustParseAddr("2001:db8::20"), netip.MustParseAddr("2001:db8:2::2")
		}
		program.ManagedSources = append(program.ManagedSources, domain.LinuxForwardBlock{SubjectID: "device", Interface: "lo", Source: netip.PrefixFrom(src, src.BitLen())})
		program.Routes = append(program.Routes, domain.LinuxRouteSelection{SubjectID: "device", RuleID: "rule", EgressID: "egress", EgressLeaseID: "lease",
			Source: src, Destination: dst, Ingress: "lo", Egress: "test-out", Gateway: gateway, Mark: 18, Mask: 255,
			Table: 101, LookupPriority: 100, TerminalPriority: 110, MaxPacketBytes: 1500, DNSSet: set.Name})
	}
	holdID, activeID, expiry := strings.Repeat("1", 64), strings.Repeat("2", 64), time.Now().Add(time.Minute)
	before, err := ObserveRoutedProtection(t.Context(), nftPath, scope.Node.TenantID, leases, program, holdID)
	if err != nil {
		t.Fatal(err)
	}
	held, err := ActivateRoutedProtection(t.Context(), nftPath, scope.Node.TenantID, leases, program, before, expiry, holdID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ActivateRoutedStage(t.Context(), nftPath, scope.Node.TenantID, leases, program, holdID, activeID, held, expiry); err == nil {
		t.Fatal("the native route activated without the DNS version's sets")
	}
	if err := ApplyLinuxDNS(t.Context(), profile, &first, second, prepared, restart); err != nil {
		t.Fatal(err)
	}
	held, err = ObserveRoutedProtection(t.Context(), nftPath, scope.Node.TenantID, leases, program, holdID)
	if err != nil {
		t.Fatal(err)
	}
	installed, err := ActivateRoutedStage(t.Context(), nftPath, scope.Node.TenantID, leases, program, holdID, activeID, held, expiry)
	if err != nil {
		t.Fatal(err)
	}
	ask("beta.example.test", "A", "192.0.2.20")
	ask("beta.example.test", "AAAA", "2001:db8::20")
	check(second, "192.0.2.20", "2001:db8::20")
	installed, err = ObserveRoutedActivation(t.Context(), nftPath, scope.Node.TenantID, leases, program, activeID)
	if err != nil || !installed.Prerouting.Installed || !installed.Forwarding.Installed {
		t.Fatalf("could not verify both live DNS-gated route chains: %v %v", installed, err)
	}
	static := program
	static.Prerouting.BaseDigest, static.Forwarding.BaseDigest = installed.Prerouting.Digest, installed.Forwarding.Digest
	static.Routes = append([]domain.LinuxRouteSelection(nil), program.Routes...)
	for i := range static.Routes {
		static.Routes[i].DNSSet = ""
	}
	transition, err := PrepareRoutedStageTransition(t.Context(), nftPath, scope.Node.TenantID, leases, ActiveRoutedStagePair(program, activeID), static)
	if err != nil || len(transition.Routes) != 0 || len(transition.ManagedSources) != 2 {
		t.Fatalf("a DNS-gated path became a static pass during replacement: %v %v", transition.Routes, err)
	}
	if _, err := RestoreRoutedStageProtection(t.Context(), nftPath, scope.Node.TenantID, leases, program, holdID, activeID, installed); err != nil {
		t.Fatal(err)
	}
	if err := RollbackPreparedLinuxDNS(t.Context(), profile, &first, second, prepared, restart); err != nil {
		t.Fatal(err)
	}
	if err := RollbackPreparedLinuxDNS(t.Context(), profile, &first, second, prepared, restart); err != nil {
		t.Fatalf("replayed DNS inverse did not confirm the known protection and prior plan: %v", err)
	}
	t.Log("native route activation refused absent sets, installed both verified DNS lookups after readiness, then restored the protection before retiring DNS")

	withdrawn, err := WithdrawLinuxDNSPlan(first, 3)
	if err != nil {
		t.Fatal(err)
	}
	remove, err := PrepareLinuxDNS(t.Context(), profile, &first, withdrawn)
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyLinuxDNS(t.Context(), profile, &first, withdrawn, remove, restart); err != nil {
		t.Fatal(err)
	}
	if err := RollbackPreparedLinuxDNS(t.Context(), profile, &first, withdrawn, remove, restart); err != nil {
		t.Fatalf("withdrawal could not restore its signed predecessor: %v", err)
	}
	check(first, "192.0.2.10", "2001:db8::10")
	if err := ApplyLinuxDNS(t.Context(), profile, &first, withdrawn, remove, restart); err != nil {
		t.Fatal(err)
	}
	if err := ApplyLinuxDNS(t.Context(), profile, &first, withdrawn, remove, restart); err != nil {
		t.Fatalf("withdrawal replay failed: %v", err)
	}
	if err := RetireLinuxDNS(t.Context(), profile, withdrawn, first); err != nil {
		t.Fatal(err)
	}
	ask("alpha.example.test", "A", "192.0.2.10")
	ask("alpha.example.test", "AAAA", "2001:db8::10")
	sets, err := ObserveLinuxDNS(t.Context(), profile, withdrawn, 2)
	if err != nil || len(sets) != 0 {
		t.Fatalf("withdrawn resolver did not verify without attachment sets: %v %v", sets, err)
	}
	if rules := string(nft("", "-j", "-t", "list", "table", "inet", profile.Table)); strings.Contains(rules, first.sets[0].Name) {
		t.Fatal("withdrawal left an old owned set")
	}
}

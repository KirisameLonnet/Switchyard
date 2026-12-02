//go:build linux && switchyard_isolated_test

package openwrt

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func TestIsolatedMosDNSNftPolicy(t *testing.T) {
	parent, binary := os.Getenv("SWITCHYARD_ISOLATED_PARENT_NET"), os.Getenv("SWITCHYARD_TEST_MOSDNS")
	if parent == "" || binary == "" {
		t.Skip("requires pinned mosdns and an isolated network namespace")
	}
	ns, nsErr := os.Readlink("/proc/self/ns/net")
	interfaces, ifErr := net.Interfaces()
	if os.Geteuid() != 0 || nsErr != nil || ns == parent || ifErr != nil || len(interfaces) != 1 || interfaces[0].Name != "lo" {
		t.Fatal("expected an isolated namespace with loopback only")
	}
	command := func(input, name string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), name, args...)
		cmd.Stdin = strings.NewReader(input)
		raw, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %s (%v)", name, args, raw, err)
		}
		return string(raw)
	}
	if strings.TrimSpace(command("", "nft", "list", "ruleset")) != "" {
		t.Fatal("expected an empty isolated nftables ruleset")
	}
	command("", "ip", "link", "set", "lo", "up")
	for _, addr := range []string{"192.0.2.10/32", "192.0.2.11/32", "203.0.113.80/32", "203.0.113.81/32"} {
		command("", "ip", "addr", "add", addr, "dev", "lo")
	}
	parse := netip.MustParsePrefix
	version := strings.TrimSpace(command("", binary, "version"))
	matcher, err := compiler.NewDNSDomainMatcher(domain.DNSDomainGroup{Version: domain.DNSGroupVersion{TenantID: "tenant", LibraryID: "lib", GroupID: "sites", Revision: 4},
		Include: []domain.DNSDomainPattern{{Kind: domain.DNSSuffix, Name: "service.example"}},
		Exclude: []domain.DNSDomainPattern{{Kind: domain.DNSExactName, Name: "ignored.service.example"}}})
	if err != nil {
		t.Fatal(err)
	}
	group := matcher.Group()
	dns := &domain.OpenWrtDNSPolicy{Scope: domain.DNSResolverScope{Node: domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "router", NamespaceID: "root"},
		IngressPointID: "lan", ResolverID: "resolver", Generation: 1}, IngressDevice: "lo", ResponseSequence: "checked_response",
		ClientNetworks: []netip.Prefix{parse("192.0.2.10/32")}, TimeoutSeconds: 30, Group: group,
		Routes: []domain.LinuxDNSBinding{{SubjectID: "client", RuleID: "domain-route", Group: group.Version}}}
	model := compiler.OpenWrtPolicyModel{NodeID: "router", NamespaceID: "root", OwnerTenant: "tenant", Distribution: "ImmortalWrt", SystemVersion: "24.10.4", Target: "x86/64", NFTVersion: "1.1.1",
		Lease: domain.OpenWrtForwardLease{LeaseID: "dns_test", NetworkInterface: "lan"}, ForwardingBaseDigest: strings.Repeat("a", 64), ClassifierBaseDigest: strings.Repeat("b", 64),
		Sources: []domain.LinuxForwardBlock{{SubjectID: "client", Interface: "lo", Source: dns.ClientNetworks[0]}}, DNS: dns,
		Egresses: []compiler.OpenWrtPolicyEgress{{ID: "wan", LeaseID: "out", Interface: "eth1", Gateway: netip.MustParseAddr("198.51.100.1"),
			Mark: 0x10000, Mask: 0xff0000, Table: 10001, LookupPriority: 80, TerminalPriority: 81, MaxPacketBytes: 1380}}}
	policy := domain.Policy{Default: &domain.Action{Kind: domain.ActionBlock}, Rules: []domain.Rule{{ID: "domain-route", Order: 1,
		Match: domain.Match{Destinations: []netip.Prefix{parse("203.0.113.80/31")}}, Action: domain.Action{Kind: domain.ActionRoute, Egress: "wan"}}}}
	program, err := compiler.CompileOpenWrtPolicyProgram("tenant", policy, model)
	if err != nil {
		t.Fatal(err)
	}
	fragment, err := compiler.RenderOpenWrtPolicy(program)
	if err != nil {
		t.Fatal(err)
	}
	load := func(definitions string) {
		command("table inet fw4 {\n"+definitions+"\nchain pre { type filter hook prerouting priority mangle; policy accept; jump swy_dns_test_cls; }\n}", "nft", "-f", "-")
	}
	load(string(fragment))
	active := func(name string) fw4ChainDump {
		t.Helper()
		output := command("", "nft", "--stateless", "-j", "list", "chain", "inet", "fw4", name)
		dump, _, err := parseManagedFW4Chain([]byte(output), name)
		if err != nil {
			t.Fatal(err)
		}
		return dump
	}
	if err := verifyPolicyProgram(program, active("swy_dns_test"), active("swy_dns_test_cls")); err != nil {
		t.Fatalf("compiled DNS predicates did not round trip through nft: %v", err)
	}
	packet := func(destination string) {
		t.Helper()
		server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(destination)})
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		client, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP("192.0.2.10")}, server.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		if _, err = client.Write([]byte("probe")); err != nil {
			t.Fatal(err)
		}
		_ = server.SetReadDeadline(time.Now().Add(time.Second))
		if _, _, err := server.ReadFromUDP(make([]byte, 32)); err != nil {
			t.Fatal(err)
		}
	}
	classPackets := func() string { return command("", "nft", "list", "chain", "inet", "fw4", "swy_dns_test_cls") }
	packet("203.0.113.80")
	if !strings.Contains(classPackets(), "counter packets 0 bytes 0") {
		t.Fatal("a destination absent from DNS was marked")
	}
	// The resolver and nft are real. The upstream is a local deterministic DNS
	// service. Use a disposable file in place of the appliance's private include.
	upstream := isolatedMosDNSUpstream(t)
	binding, groups := openWrtPolicyMosDNS(dns)
	include, tag, err := MosDNSInclude(dns.Scope)
	if err != nil {
		t.Fatal(err)
	}
	const listen = "127.0.0.1:15351"
	base := []byte(fmt.Sprintf(`include: [%s]
plugins:
- tag: native_upstream
  type: forward
  args:
    upstreams:
    - addr: udp://%s
- tag: checked_response
  type: sequence
  args:
  - exec: '$native_upstream'
  - exec: '$%s'
- tag: dns_udp
  type: udp_server
  args:
    entry: checked_response
    listen: %s
`, include, upstream, tag, listen))
	before, err := PrepareMosDNSPlan(binding, version, base, nil)
	if err != nil {
		t.Fatal(err)
	}
	next, err := PrepareMosDNSPlan(binding, version, base, groups)
	if err != nil {
		t.Fatal(err)
	}
	temp := t.TempDir()
	configFile, fragmentFile := filepath.Join(temp, "resolver.yaml"), filepath.Join(temp, before.fragmentName)
	if err := os.WriteFile(configFile, bytes.ReplaceAll(base, []byte(include), []byte(fragmentFile)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fragmentFile, before.Include(), 0600); err != nil {
		t.Fatal(err)
	}
	dir, err := os.Open(temp)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	var resolver *exec.Cmd
	var log bytes.Buffer
	stop := func() {
		if resolver != nil {
			_ = resolver.Process.Signal(unix.SIGTERM)
			_ = resolver.Wait()
			resolver = nil
		}
	}
	t.Cleanup(func() {
		stop()
		if t.Failed() {
			t.Log(log.String())
		}
	})
	ready := func() {
		resolver = exec.CommandContext(t.Context(), binary, "start", "-c", configFile)
		resolver.Stdout, resolver.Stderr = &log, &log
		if err := resolver.Start(); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 20; i++ {
			if exec.CommandContext(t.Context(), "dig", "@127.0.0.1", "-p", "15351", "boot.invalid", "A", "+short", "+tries=1", "+time=1").Run() == nil {
				return
			}
		}
		t.Fatal("mosdns did not start")
	}
	if err := swapFW4Fragment(int(dir.Fd()), before.fragmentName, before.Include(), next.Include()); err != nil {
		t.Fatal(err)
	}
	ready()
	ask := func(source, name, family, expected string) {
		reply := strings.TrimSpace(command("", "dig", "-b", source, "@127.0.0.1", "-p", "15351", name, family, "+short", "+tries=1", "+time=1"))
		if reply != expected {
			t.Fatalf("unexpected %s %s answer %q", name, family, reply)
		}
	}
	ask("192.0.2.11", "target.service.example", "A", "203.0.113.80")
	ask("192.0.2.10", "ignored.service.example", "A", "203.0.113.81")
	sets, err := ObserveMosDNSAddressSets(t.Context(), next, 1)
	if err != nil || len(sets) != 2 || len(sets[0].Members) != 0 || len(sets[1].Members) != 0 {
		t.Fatalf("foreign source or excluded DNS name reached the owned sets: %+v %v", sets, err)
	}
	ask("192.0.2.10", "target.service.example", "A", "203.0.113.80")
	ask("192.0.2.10", "target.service.example", "AAAA", "2001:db8:203::80")
	sets, err = ObserveMosDNSAddressSets(t.Context(), next, 2)
	if err != nil || len(sets) != 2 || len(sets[0].Members) != 1 || len(sets[1].Members) != 1 ||
		sets[0].Members[0].Address.String() != "203.0.113.80" || sets[1].Members[0].Address.String() != "2001:db8:203::80" {
		t.Fatalf("actual resolver response was not captured for both address families: %+v %v", sets, err)
	}
	packet("203.0.113.81")
	packet("203.0.113.80")
	if !strings.Contains(classPackets(), "counter packets 1 bytes") {
		t.Fatal("the native routing selector did not mark exactly the learned destination")
	}
	stop()
	if err := swapFW4Fragment(int(dir.Fd()), before.fragmentName, next.Include(), before.Include()); err != nil {
		t.Fatal(err)
	}
	command("", "nft", "delete", "table", "inet", "fw4")
	load("chain swy_dns_test {}\nchain swy_dns_test_cls {}")
	ready()
	ask("192.0.2.10", "target.service.example", "A", "203.0.113.80")
	if _, err := ObserveMosDNSAddressSets(t.Context(), next, 3); err == nil {
		t.Fatal("rollback retained a DNS policy set")
	}
}

func isolatedMosDNSUpstream(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, peer, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			var request dnsmessage.Message
			if request.Unpack(buf[:n]) != nil || len(request.Questions) != 1 {
				continue
			}
			q := request.Questions[0]
			answer := dnsmessage.Message{Header: dnsmessage.Header{ID: request.ID, Response: true, RecursionAvailable: true}, Questions: request.Questions}
			name := q.Name.String()
			if name == "target.service.example." || name == "ignored.service.example." {
				h := dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 10}
				if q.Type == dnsmessage.TypeA {
					ip := [4]byte{203, 0, 113, 80}
					if name == "ignored.service.example." {
						ip[3] = 81
					}
					answer.Answers = append(answer.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AResource{A: ip}})
				} else if q.Type == dnsmessage.TypeAAAA {
					ip := netip.MustParseAddr("2001:db8:203::80").As16()
					answer.Answers = append(answer.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AAAAResource{AAAA: ip}})
				}
			}
			if raw, err := answer.Pack(); err == nil {
				_, _ = conn.WriteToUDP(raw, peer)
			}
		}
	}()
	return conn.LocalAddr().String()
}

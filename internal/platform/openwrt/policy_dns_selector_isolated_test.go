//go:build linux && switchyard_isolated_test

package openwrt

import (
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// TestIsolatedOpenWrtDNSCandidateGate proves the DNS gate order and the local
// selector against a real kernel, without a resolver binary: the classifier
// requires destination-set membership *and* enters the selector group, so an
// address never added to the effective set is not routed, an address added to
// the set is routed, and a switch moves only the connections after it.
func TestIsolatedOpenWrtDNSCandidateGate(t *testing.T) {
	parent := os.Getenv("SWITCHYARD_ISOLATED_PARENT_NET")
	if parent == "" {
		t.Skip("requires an isolated user and network namespace")
	}
	nft := isolatedNFT(t)
	run := func(input string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), nft, args...)
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("nft %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	if out, err := exec.CommandContext(t.Context(), "ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("loopback: %v %s", err, out)
	}
	for _, address := range []string{"192.0.2.10/32", "203.0.113.80/32"} {
		if out, err := exec.CommandContext(t.Context(), "ip", "addr", "add", address, "dev", "lo").CombinedOutput(); err != nil &&
			!strings.Contains(string(out), "File exists") {
			t.Fatalf("fixture address: %v %s", err, out)
		}
	}
	// The mark the classifier sets must resolve to the loopback device, so the
	// test observes classification rather than a missing native route.
	for _, slot := range []struct{ mark, table string }{{"0x01000000", "4101"}, {"0x02000000", "4102"}} {
		if out, err := exec.CommandContext(t.Context(), "ip", "route", "add", "default", "dev", "lo", "table", slot.table).CombinedOutput(); err != nil &&
			!strings.Contains(string(out), "File exists") {
			t.Fatalf("fixture route: %v %s", err, out)
		}
		if out, err := exec.CommandContext(t.Context(), "ip", "rule", "add", "fwmark", slot.mark+"/0xff000000", "lookup", slot.table).CombinedOutput(); err != nil &&
			!strings.Contains(string(out), "File exists") {
			t.Fatalf("fixture rule: %v %s", err, out)
		}
	}
	resolver := domain.DNSResolverScope{Node: domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "router", NamespaceID: "root"},
		IngressPointID: "lan", ResolverID: "resolver", Generation: 1}
	matcher, err := compiler.NewDNSDomainMatcher(domain.DNSDomainGroup{
		Version: domain.DNSGroupVersion{TenantID: "tenant", LibraryID: "lib", GroupID: "sites", Revision: 1},
		Include: []domain.DNSDomainPattern{{Kind: domain.DNSSuffix, Name: "service.example"}}})
	if err != nil {
		t.Fatal(err)
	}
	group := matcher.Group()
	set, _ := compiler.OpenWrtDNSSetIdentity(domain.DNSAddressSetKey{Resolver: resolver, Group: group.Version, Family: domain.PathIPv4})
	dns := &domain.OpenWrtDNSPolicy{Scope: resolver, IngressDevice: "lo", ResponseSequence: "checked_response",
		ClientNetworks: []netip.Prefix{netip.MustParsePrefix("192.0.2.10/32")}, TimeoutSeconds: 30, Group: group,
		Routes: []domain.LinuxDNSBinding{{SubjectID: "client", RuleID: "domain-route", Group: group.Version}}}
	model := compiler.OpenWrtPolicyModel{NodeID: "router", NamespaceID: "root", OwnerTenant: "tenant",
		Distribution: "OpenWrt", SystemVersion: "25.12.6", Target: "x86/64", NFTVersion: "1.1.7",
		Lease:                domain.OpenWrtForwardLease{LeaseID: "dns_sel", NetworkInterface: "lan"},
		ForwardingBaseDigest: strings.Repeat("a", 64), ClassifierBaseDigest: strings.Repeat("b", 64),
		Sources: []domain.LinuxForwardBlock{{SubjectID: "client", Interface: "lo", Source: dns.ClientNetworks[0]}}, DNS: dns,
		Egresses: []compiler.OpenWrtPolicyEgress{
			// The classifier is what this test exercises; the forwarding
			// chain of a real appliance names distinct egress devices.
			{ID: "wan-a", LeaseID: "lease-a", Interface: "wan0", Gateway: netip.MustParseAddr("192.0.2.1"), Mark: 0x01000000, Mask: 0xff000000,
				Table: 4101, LookupPriority: 80, TerminalPriority: 81, MaxPacketBytes: 1380},
			{ID: "wan-b", LeaseID: "lease-b", Interface: "wan1", Gateway: netip.MustParseAddr("192.0.2.2"), Mark: 0x02000000, Mask: 0xff000000,
				Table: 4102, LookupPriority: 82, TerminalPriority: 83, MaxPacketBytes: 1380}}}
	policy := domain.Policy{Default: &domain.Action{Kind: domain.ActionBlock}, Rules: []domain.Rule{{ID: "domain-route", Order: 1,
		Match:  domain.Match{Destinations: []netip.Prefix{netip.MustParsePrefix("203.0.113.80/32")}},
		Action: domain.Action{Kind: domain.ActionRoute, Egress: "wan-a", Alternatives: []string{"wan-b"}}}}}
	program, err := compiler.CompileOpenWrtPolicyProgram("tenant", policy, model)
	if err != nil {
		t.Fatal(err)
	}
	if len(program.Routing.Selectors) != 1 || len(program.Routing.Selectors[0].Candidates) != 2 {
		t.Fatalf("the DNS rule did not publish both candidates: %+v", program.Routing.Selectors)
	}
	selector := program.Routing.Selectors[0]
	fragment, err := compiler.RenderOpenWrtPolicy(program)
	if err != nil {
		t.Fatal(err)
	}
	// The policy group is entered with goto, so it never returns to the
	// calling chain. The probes therefore live in a later prerouting base
	// chain, which still sees the mark the group left.
	run("table inet fw4 {\n"+string(fragment)+`
chain pre {
  type filter hook prerouting priority mangle; policy accept;
  jump swy_dns_sel_cls;
}
chain probe {
  type filter hook prerouting priority mangle + 5; policy accept;
  meta mark & 0xff000000 == 0x01000000 counter comment "probe-a"
  meta mark & 0xff000000 == 0x02000000 counter comment "probe-b"
}
}`, "-f", "-")
	marked := func() (float64, float64) {
		return counterValue(t, nft, "probe-a"), counterValue(t, nft, "probe-b")
	}
	// A connection to an address that never entered the effective set must not
	// be routed: the set predicate is part of the classifier rule itself.
	// The fixture address is local, so a dial always succeeds. What this test
	// observes is the classification counters: a packet is routed only when
	// the classifier marked it.
	dial := func(destination string) {
		conn, err := net.DialTimeout("tcp", destination+":41001", 300*time.Millisecond)
		if err == nil {
			conn.Close()
		}
	}
	listener, err := net.Listen("tcp", "203.0.113.80:41001")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var accepted []net.Conn
	t.Cleanup(func() {
		for _, conn := range accepted {
			conn.Close()
		}
	})
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			// Keep the accepted side open so an established connection stays
			// established across the switch.
			accepted = append(accepted, conn)
		}
	}()
	dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IP{192, 0, 2, 10}}, Timeout: 400 * time.Millisecond}
	connect := func() net.Conn {
		t.Helper()
		conn, err := dialer.Dial("tcp", "203.0.113.80:41001")
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		return conn
	}
	probe := func(conn net.Conn) {
		t.Helper()
		if _, err := conn.Write([]byte("gate-probe")); err != nil {
			t.Fatalf("probe: %v", err)
		}
		time.Sleep(120 * time.Millisecond)
	}
	// Before the resolver admits the address the set is empty, so nothing is
	// marked even though the client matches the policy source.
	before, _ := marked()
	dial("203.0.113.80")
	after, _ := marked()
	if after != before {
		t.Fatalf("an address absent from the set was classified: %v -> %v", before, after)
	}
	// The resolver's own admission is the only thing that adds membership.
	run("add element inet fw4 "+set+" { 203.0.113.80 timeout 30s }", "-f", "-")
	conn := connect()
	probe(conn)
	if a, _ := marked(); a == 0 {
		t.Fatalf("the admitted address was not routed by the initial candidate:\n%s\n%s", run("", "list", "chain", "inet", "fw4", "swy_dns_sel_cls"), run("", "list", "chain", "inet", "fw4", "probe"))
	}
	// A switch moves new connections only; the established one keeps its mark.
	switched, err := compiler.LinuxSelectorSwitchText(selector, 1)
	if err != nil || len(switched) == 0 {
		t.Fatalf("the switch text was not rendered: %v", err)
	}
	run(string(switched), "-f", "-")
	beforeA, beforeB := marked()
	probe(conn)
	afterA, afterB := marked()
	if afterA != beforeA+1 || afterB != beforeB {
		t.Fatalf("an established connection followed the switch: a %v->%v b %v->%v", beforeA, afterA, beforeB, afterB)
	}
	fresh := connect()
	defer fresh.Close()
	probe(fresh)
	if _, b := marked(); b == 0 {
		t.Fatal("a new connection did not use the switched candidate")
	}
	// The gate still decides: a non-member destination is not routed even
	// after a switch.
	rejectedA, rejectedB := marked()
	dial("203.0.113.81")
	if a, b := marked(); a != rejectedA || b != rejectedB {
		t.Fatalf("a non-member address reached a candidate counter: a %v->%v b %v->%v", rejectedA, a, rejectedB, b)
	}
	t.Log("DNS gate order and the local selector held with two preinstalled candidates")
}

func counterValue(t *testing.T, nft, comment string) float64 {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), nft, "-j", "list", "chain", "inet", "fw4", "probe").CombinedOutput()
	if err != nil {
		t.Fatalf("list chain: %v\n%s", err, out)
	}
	var live struct {
		Nftables []struct {
			Rule *struct {
				Comment string `json:"comment"`
				Expr    []struct {
					Counter *struct {
						Packets uint64 `json:"packets"`
					} `json:"counter"`
				} `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if json.Unmarshal(out, &live) != nil {
		t.Fatalf("counter readback: %s", out)
	}
	for _, entry := range live.Nftables {
		if entry.Rule == nil || entry.Rule.Comment != comment {
			continue
		}
		for _, expr := range entry.Rule.Expr {
			if expr.Counter != nil {
				return float64(expr.Counter.Packets)
			}
		}
	}
	t.Fatalf("counter %q is missing:\n%s", comment, out)
	return 0
}

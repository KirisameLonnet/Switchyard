//go:build linux && switchyard_isolated_test

package dnsgate

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// Topology, all inside one disposable network namespace plus one child
// namespace "upstream" that holds the DNS servers:
//
//	eg_a (10.1.0.1) <-> ua    egress A, table 101
//	eg_b (10.2.0.1) <-> ub    egress B, table 102
//	eg_d (10.3.0.1) <-> ud    host default route, never an approved egress
//
// The upstream answers 203.0.113.53 (the whitelisted class's recursive
// resolver) and 203.0.113.54 (the ordinary resolver). Postrouting counters per
// output interface and destination class prove where each packet left.

const (
	classResolver = "203.0.113.53:53"
	plainResolver = "203.0.113.54:53"
	classTraffic  = "198.51.100.7"
)

func TestUpstreamHelper(t *testing.T) {
	if os.Getenv("SWY_DNSCLASS_UPSTREAM") == "" {
		t.Skip("helper process")
	}
	sh := func(args ...string) {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			fmt.Printf("fail ip %v: %v %s\n", args, err, out)
			os.Exit(1)
		}
	}
	for range 500 {
		if _, err := net.InterfaceByName("ud"); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	sh("link", "set", "lo", "up")
	for name, addr := range map[string]string{"ua": "10.1.0.2/24", "ub": "10.2.0.2/24", "ud": "10.3.0.2/24"} {
		sh("addr", "add", addr, "dev", name)
		sh("link", "set", name, "up")
	}
	sh("addr", "add", "203.0.113.53/32", "dev", "lo")
	sh("addr", "add", "203.0.113.54/32", "dev", "lo")
	for _, name := range []string{"all", "default", "ua", "ub", "ud"} {
		os.WriteFile("/proc/sys/net/ipv4/conf/"+name+"/rp_filter", []byte("0"), 0o644)
	}
	for _, addr := range []string{classResolver, plainResolver} {
		conn, err := net.ListenPacket("udp4", addr)
		if err != nil {
			fmt.Println("fail listen", err)
			os.Exit(1)
		}
		go func() {
			buf := make([]byte, 1500)
			for {
				n, peer, err := conn.ReadFrom(buf)
				if err != nil {
					return
				}
				var q dnsmessage.Message
				if q.Unpack(buf[:n]) != nil || len(q.Questions) != 1 {
					continue
				}
				q.Response, q.RecursionAvailable = true, true
				q.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body: &dnsmessage.AResource{A: [4]byte{203, 0, 113, 7}}}}
				if reply, err := q.Pack(); err == nil {
					conn.WriteTo(reply, peer)
				}
			}
		}()
	}
	fmt.Println("ready")
	select {}
}

type lab struct {
	t    *testing.T
	ctx  context.Context
	run  func(string, ...string) string
	nft  func(string, ...string) string
	pol  domain.LinuxLocalPolicy
	grp  domain.LinuxSelectorGroup
	gate Gate
}

func (l *lab) counters() map[string]uint64 {
	out := map[string]uint64{}
	for _, egress := range []string{"a", "b", "d", "s"} {
		for _, kind := range []string{"dns", "traffic"} {
			name := "c_" + egress + "_" + kind
			var doc struct {
				Nftables []struct {
					Counter *struct{ Packets uint64 } `json:"counter"`
				} `json:"nftables"`
			}
			if json.Unmarshal([]byte(l.nft("", "-j", "list", "counter", "inet", "probe", name)), &doc) != nil {
				l.t.Fatal("unreadable counter ", name)
			}
			for _, item := range doc.Nftables {
				if item.Counter != nil {
					out[egress+"/"+kind] = item.Counter.Packets
				}
			}
		}
	}
	return out
}

// exercise sends one whitelisted DNS query, one ordinary query and one class
// traffic datagram, and returns the packet deltas per egress and kind plus the
// RCODE of the whitelisted answer.
func (l *lab) exercise() (map[string]uint64, dnsmessage.RCode, dnsmessage.RCode) {
	before := l.counters()
	ask := func(name string) dnsmessage.RCode {
		q := dnsmessage.Message{Header: dnsmessage.Header{ID: 7, RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
		raw, _ := q.Pack()
		ctx, cancel := context.WithTimeout(l.ctx, 1200*time.Millisecond)
		defer cancel()
		var reply dnsmessage.Message
		if reply.Unpack(l.gate.Answer(ctx, netip.MustParseAddr("192.0.2.2"), raw)) != nil {
			l.t.Fatal("unparsable gate answer")
		}
		return reply.RCode
	}
	class, plain := ask("claude.test."), ask("ordinary.test.")
	conn, err := net.Dial("udp4", classTraffic+":9999")
	if err != nil {
		l.t.Fatal(err)
	}
	conn.Write([]byte("payload"))
	conn.Close()
	time.Sleep(200 * time.Millisecond)
	after := l.counters()
	delta := map[string]uint64{}
	for key, value := range after {
		delta[key] = value - before[key]
	}
	return delta, class, plain
}

func (l *lab) expect(name string, delta map[string]uint64, want map[string]bool) {
	l.t.Helper()
	l.t.Logf("phase %q packets per egress/kind: %v", name, delta)
	for key, value := range delta {
		if want[key] != (value > 0) {
			l.t.Fatalf("%s: egress/kind %s carried %d packets, expected present=%v; all=%v", name, key, value, want[key], delta)
		}
	}
}

// newDNSClassLab builds the topology. withDNSMarks installs the class DNS mark
// rules; without them the agent is modelled as "not installed" for the class.
func newDNSClassLab(t *testing.T, withDNSMarks bool) (*lab, *uint32) {
	parent := os.Getenv("SWITCHYARD_ISOLATED_PARENT_NET")
	if parent == "" {
		t.Skip("requires a new isolated network namespace")
	}
	current, _ := os.Readlink("/proc/self/ns/net")
	if os.Geteuid() != 0 || current == parent {
		t.Fatal("refusing non-isolated namespace")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	t.Cleanup(cancel)
	run := func(name string, args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v %s", name, args, err, out)
		}
		return string(out)
	}
	nft := func(input string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, "nft", append(args[:len(args):len(args)], func() []string {
			if input != "" {
				return []string{"-f", "-"}
			}
			return nil
		}()...)...)
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("nft %v: %v %s\n%s", args, err, out, input)
		}
		return string(out)
	}
	os.WriteFile("/proc/sys/net/ipv6/conf/all/disable_ipv6", []byte("1"), 0o644)
	os.WriteFile("/proc/sys/net/ipv6/conf/default/disable_ipv6", []byte("1"), 0o644)
	run("ip", "link", "set", "lo", "up")

	self, _ := os.Executable()
	child := exec.CommandContext(ctx, "unshare", "--net", self, "-test.run", "^TestUpstreamHelper$")
	child.Env = append(os.Environ(), "SWY_DNSCLASS_UPSTREAM=1")
	stdout, _ := child.StdoutPipe()
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { child.Process.Kill(); child.Wait() })
	pid := fmt.Sprint(child.Process.Pid)
	for range 500 {
		if ns, _ := os.Readlink("/proc/" + pid + "/ns/net"); ns != "" && ns != current {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, side := range []struct{ local, peer, addr string }{{"eg_a", "ua", "10.1.0.1/24"}, {"eg_b", "ub", "10.2.0.1/24"}, {"eg_d", "ud", "10.3.0.1/24"}} {
		run("ip", "link", "add", side.local, "type", "veth", "peer", "name", side.peer)
		run("ip", "link", "set", side.peer, "netns", pid)
		run("ip", "addr", "add", side.addr, "dev", side.local)
		run("ip", "link", "set", side.local, "up")
	}
	for _, name := range []string{"all", "default", "eg_a", "eg_b", "eg_d"} {
		os.WriteFile("/proc/sys/net/ipv4/conf/"+name+"/rp_filter", []byte("0"), 0o644)
	}
	reader := bufio.NewReader(stdout)
	if line, _ := reader.ReadString('\n'); !strings.HasPrefix(line, "ready") {
		t.Fatalf("upstream namespace did not start: %q", line)
	}
	run("ip", "route", "add", "default", "via", "10.3.0.2", "dev", "eg_d")
	run("ip", "route", "add", "default", "via", "10.1.0.2", "dev", "eg_a", "table", "101")
	run("ip", "route", "add", "default", "via", "10.2.0.2", "dev", "eg_b", "table", "102")
	for _, rule := range [][]string{{"100", "0x1/0xff", "table", "101"}, {"110", "0x1/0xff", "unreachable"},
		{"120", "0x2/0xff", "table", "102"}, {"130", "0x2/0xff", "unreachable"}} {
		run("ip", append([]string{"-4", "rule", "add", "priority", rule[0], "fwmark"}, rule[1:]...)...)
	}

	run("ip", "link", "add", "swysink", "type", "dummy")
	run("ip", "link", "set", "swysink", "up")
	// Policy: one class "claude" with approved candidates [a, b]. Its traffic
	// destination is classTraffic; its DNS binding is derived from the same
	// class routes, so both share one selector group.
	egresses := []compiler.LinuxLocalEgress{
		{ID: "a", LeaseID: "la", Interface: "eg_a", Gateway: netip.MustParseAddr("10.1.0.2"), Mark: 1, Mask: 0xff, Table: 101, LookupPriority: 100, TerminalPriority: 110},
		{ID: "b", LeaseID: "lb", Interface: "eg_b", Gateway: netip.MustParseAddr("10.2.0.2"), Mark: 2, Mask: 0xff, Table: 102, LookupPriority: 120, TerminalPriority: 130}}
	local, err := compiler.ResolveLinuxLocalPolicy(domain.LinuxLocalPolicy{ProbeMark: 0x40000001, Classes: []domain.LinuxLocalPolicyClass{{
		ID: "claude", Family: domain.PathIPv4, Destinations: []netip.Prefix{netip.MustParsePrefix(classTraffic + "/32")},
		Protocols: []uint8{17}, Egresses: []string{"a", "b"}}}}, egresses)
	if err != nil || len(local.Selectors) != 1 {
		t.Fatalf("%+v %v", local, err)
	}
	group := local.Selectors[0]
	version := domain.DNSGroupVersion{TenantID: "t", LibraryID: "l", GroupID: "claude", Revision: 1}
	matcher, err := compiler.NewDNSDomainMatcher(domain.DNSDomainGroup{Version: version, Include: []domain.DNSDomainPattern{{Kind: domain.DNSSuffix, Name: "claude.test"}}})
	if err != nil {
		t.Fatal(err)
	}
	version = matcher.Group().Version
	dns := domain.OpenWrtDNSPolicy{Group: matcher.Group(), Routes: []domain.LinuxDNSBinding{{SubjectID: "s", RuleID: "r", Group: version}},
		Gate: &domain.OpenWrtDNSGate{Upstream: netip.MustParseAddrPort(plainResolver), ProtectedUpstream: netip.MustParseAddrPort(classResolver),
			UpstreamBindings: []domain.DNSClassUpstreamBinding{{Group: version, Mark: 0x40, Mask: 0xff}},
			UpstreamSink:     &domain.DNSClassSink{Device: "swysink", Table: 200, Priority: 90}}}
	program := domain.LinuxRoutedProgram{Selectors: local.Selectors,
		Routes: []domain.LinuxRouteSelection{{SubjectID: "s", RuleID: "r", EgressID: "a", Mark: 1, Mask: 0xff, SelectorID: group.ID}}}
	marks, err := compiler.ResolveDNSClassMarks(dns, program, &local)
	if err != nil {
		t.Fatal(err)
	}
	// The compiled sink: a table holding only the discard device, and the RPDB
	// rule that sends class-marked sockets there until the class chain rewrites them.
	run("ip", "route", "add", "default", "dev", dns.Gate.UpstreamSink.Device, "table", fmt.Sprint(dns.Gate.UpstreamSink.Table))
	for _, rule := range compiler.DNSClassSinkRPDB(*dns.Gate.UpstreamSink, marks) {
		run("ip", "-4", "rule", "add", "priority", fmt.Sprint(rule.Priority), "fwmark", fmt.Sprintf("%#x/%#x", rule.MarkValue, rule.MarkMask), "table", fmt.Sprint(rule.Table))
	}
	fragment, err := compiler.RenderOpenWrtLocalPolicy(local, "swytest01")
	if err != nil {
		t.Fatal(err)
	}
	text := string(fragment) // both OUTPUT hooks render as `type route`
	if withDNSMarks {
		chain, err := compiler.RenderOpenWrtDNSClassChain(marks, local.Selectors, "swytest01")
		if err != nil {
			t.Fatal(err)
		}
		text += string(chain)
	}
	nft("table inet fw4 {\n"+text+"}\n", "-f", "-")
	counters := "table inet probe {\n"
	rules := ""
	for _, egress := range []string{"a", "b", "d", "s"} {
		for kind, port := range map[string]int{"dns": 53, "traffic": 9999} {
			counters += fmt.Sprintf("\tcounter c_%s_%s {}\n", egress, kind)
			rules += fmt.Sprintf("\t\toifname \"%s\" udp dport %d counter name c_%s_%s\n", ifaceOf(egress), port, egress, kind)
		}
	}
	nft(counters+"\tchain post { type filter hook postrouting priority 100; policy accept;\n"+rules+"\t}\n}\n", "-f", "-")

	l := &lab{t: t, ctx: ctx, run: run, nft: nft, pol: local, grp: group}
	mark := new(uint32)
	l.gate = Gate{
		Begin: func(context.Context, netip.Addr) (Session, error) {
			return &testSession{policy: dns, admit: func([]domain.DNSGroupVersion, []netip.Addr) (time.Time, error) {
				return time.Now().Add(30 * time.Second), nil
			}}, nil
		},
		Exchange: Exchange,
		Bind: func(b domain.DNSClassUpstreamBinding, _ *domain.DNSClassSink) (ExchangeFunc, error) {
			*mark = b.Mark
			return BoundExchange(b.Mark)
		},
	}
	return l, mark
}

func ifaceOf(egress string) string {
	if egress == "s" {
		return "swysink"
	}
	return "eg_" + egress
}

func dnsClassOnly(egress string) map[string]bool {
	return map[string]bool{egress + "/dns": true, egress + "/traffic": true, "d/dns": true}
}

// Case 1: the class DNS mark rule is installed. Class DNS follows the selector
// exactly like class traffic, through a route-type hook that re-selects the route.
func TestIsolatedDNSClassFollowsTrafficEgress(t *testing.T) {
	l, mark := newDNSClassLab(t, true)
	nft, group := l.nft, l.grp
	only := dnsClassOnly

	// 1. Normal: candidate A. Class DNS and class traffic both leave by A; the
	// ordinary resolver keeps the host default (d), which carries no class packet.
	delta, class, plain := l.exercise()
	if class != dnsmessage.RCodeSuccess || plain != dnsmessage.RCodeSuccess || *mark != 0x40 {
		t.Fatalf("normal: class=%v plain=%v mark=%#x", class, plain, *mark)
	}
	l.expect("normal", delta, only("a"))
	if delta["d/dns"] != 1 {
		t.Fatalf("ordinary resolution must be the only DNS on the default path: %v", delta)
	}

	// 2. Switch to B with the same atomic element change that moves traffic.
	switchText, err := compiler.LinuxSelectorSwitchText(group, 1)
	if err != nil {
		t.Fatal(err)
	}
	nft(string(switchText), "-f", "-")
	delta, class, plain = l.exercise()
	if class != dnsmessage.RCodeSuccess || plain != dnsmessage.RCodeSuccess {
		t.Fatalf("after switch: class=%v plain=%v", class, plain)
	}
	l.expect("after switch to B", delta, only("b"))

	// 3. Back to A, then no candidate at all: the element is removed. The class
	// query fails, the class traffic is dropped, and nothing leaves by any path.
	switchText, _ = compiler.LinuxSelectorSwitchText(group, 0)
	nft(string(switchText), "-f", "-")
	delta, _, _ = l.exercise()
	l.expect("back to A", delta, only("a"))
	nft(fmt.Sprintf("delete element inet fw4 %s { %d }\n", compiler.LinuxSelectorMapName(group.ID), compiler.LinuxSelectorKey), "-f", "-")
	delta, class, plain = l.exercise()
	if class != dnsmessage.RCodeServerFailure {
		t.Fatalf("all candidates unavailable: class query must SERVFAIL, got %v", class)
	}
	if plain != dnsmessage.RCodeSuccess {
		t.Fatalf("ordinary resolution must be unaffected, got %v", plain)
	}
	l.expect("all unavailable", delta, map[string]bool{"d/dns": true})
	if delta["d/dns"] != 1 {
		t.Fatalf("only the ordinary query may use the default path: %v", delta)
	}
}

// Case 2: the nft class rule is absent (agent not installed, chain flushed).
// The RPDB sink rule must keep the class query off every real egress: it
// fails, and no DNS packet for the class reaches an egress or the default path.
func TestIsolatedDNSClassFailsClosedWithoutNftRule(t *testing.T) {
	l, _ := newDNSClassLab(t, false)
	delta, class, plain := l.exercise()
	if class != dnsmessage.RCodeServerFailure || plain != dnsmessage.RCodeSuccess {
		t.Fatalf("class=%v plain=%v", class, plain)
	}
	t.Logf("phase \"nft class rule absent\" packets per egress/kind: %v", delta)
	if delta["a/dns"] != 0 || delta["b/dns"] != 0 || delta["d/dns"] != 1 || delta["s/dns"] == 0 {
		t.Fatalf("class DNS must only reach the sink, ordinary DNS the default path: %v", delta)
	}
}

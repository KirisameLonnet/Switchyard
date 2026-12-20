//go:build linux && switchyard_isolated_test

package openwrt

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func TestPacketLengthHelper(t *testing.T) {
	mode := os.Getenv("SWY_PLEN_HELPER")
	if mode == "" {
		t.Skip("internal helper mode")
	}
	target := os.Getenv("SWY_PLEN_TARGET")
	src := os.Getenv("SWY_PLEN_SRC")
	switch mode {
	case "recv-udp":
		addr, err := net.ResolveUDPAddr("udp4", "0.0.0.0:19999")
		if err != nil {
			t.Fatal(err)
		}
		conn, err := net.ListenUDP("udp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 2048)
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("recv-udp failed: %v", err)
		}
		fmt.Printf("RECV_UDP=%d FROM=%s\n", n, from.IP)
	case "send-udp-df0":
		sendUDP(t, src, target, 19999, 1472, false)
	case "send-udp-df1":
		sendUDP(t, src, target, 19999, 1472, true)
	case "tcp-srv":
		ln, err := net.Listen("tcp4", "0.0.0.0:20000")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
		conn, err := ln.Accept()
		if err != nil {
			t.Fatalf("tcp accept: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		data, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("tcp read: %v", err)
		}
		fmt.Printf("TCP_RECV=%d\n", len(data))
	case "tcp-cli":
		dialer := net.Dialer{
			LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)},
			Timeout:   3 * time.Second,
		}
		conn, err := dialer.Dial("tcp4", net.JoinHostPort(target, "20000"))
		if err != nil {
			t.Fatalf("tcp dial: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		payload := bytes.Repeat([]byte("S"), 32*1024)
		if _, err := conn.Write(payload); err != nil {
			t.Fatalf("tcp write: %v", err)
		}
		if tcp, ok := conn.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
		fmt.Printf("TCP_SENT=%d\n", len(payload))
	default:
		t.Fatalf("unknown helper mode %q", mode)
	}
}

func sendUDP(t *testing.T, src, target string, port, payloadLen int, dontFrag bool) {
	t.Helper()
	var icmpFD int
	if dontFrag {
		var err error
		icmpFD, err = syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_ICMP)
		if err != nil {
			t.Fatalf("raw icmp socket: %v", err)
		}
		defer syscall.Close(icmpFD)
		tv := syscall.Timeval{Sec: 3}
		_ = syscall.SetsockoptTimeval(icmpFD, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_UDP)
	if err != nil {
		t.Fatalf("udp socket: %v", err)
	}
	defer syscall.Close(fd)
	discover := syscall.IP_PMTUDISC_DONT
	if dontFrag {
		discover = syscall.IP_PMTUDISC_DO
	}
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_MTU_DISCOVER, discover); err != nil {
		t.Fatalf("IP_MTU_DISCOVER: %v", err)
	}
	var src4 [4]byte
	copy(src4[:], net.ParseIP(src).To4())
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: src4}); err != nil {
		t.Fatalf("udp bind: %v", err)
	}
	var dst4 [4]byte
	copy(dst4[:], net.ParseIP(target).To4())
	payload := bytes.Repeat([]byte("A"), payloadLen)
	if err := syscall.Sendto(fd, payload, 0, &syscall.SockaddrInet4{Port: port, Addr: dst4}); err != nil {
		t.Fatalf("udp sendto: %v", err)
	}
	if !dontFrag {
		fmt.Printf("UDP_SENT_DF0=%d\n", payloadLen)
		return
	}
	buf := make([]byte, 512)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		n, _, err := syscall.Recvfrom(icmpFD, buf, 0)
		if err != nil {
			t.Fatalf("waiting for ICMP frag-needed failed: %v", err)
		}
		if n < 28 {
			continue
		}
		ihl := int(buf[0]&0x0f) * 4
		if n < ihl+8 {
			continue
		}
		icmpType, icmpCode := buf[ihl], buf[ihl+1]
		if icmpType == 3 && icmpCode == 4 {
			mtu := binary.BigEndian.Uint16(buf[ihl+6 : ihl+8])
			fmt.Printf("ICMP_FRAG_NEEDED=3/4 MTU=%d\n", mtu)
			return
		}
	}
	t.Fatal("timed out waiting for ICMP Type 3 Code 4")
}

// TestIsolatedPacketLengthNoLeak verifies icsm-1601: 1500-MTU LAN traffic aimed
// at a policy or whitelist destination routed through a smaller-MTU egress
// (1280 for OpenWrt/DNS whitelist, 1380 for Linux routed) is fragmented (DF=0),
// triggers ICMP Fragmentation Needed (DF=1), and completes TCP transfers using
// rt-mtu MSS clamping with zero packets leaking onto the default egress.
func TestIsolatedPacketLengthNoLeak(t *testing.T) {
	parent := os.Getenv("SWITCHYARD_ISOLATED_PARENT_NET")
	if parent == "" {
		t.Skip("requires an isolated user+net namespace (SWITCHYARD_ISOLATED_PARENT_NET)")
	}
	ns, err := os.Readlink("/proc/self/ns/net")
	if err != nil || ns == parent || os.Geteuid() != 0 {
		t.Fatalf("must run inside an isolated namespace as uid 0 (ns=%q parent=%q euid=%d err=%v)", ns, parent, os.Geteuid(), err)
	}
	cases := []struct {
		name      string
		mode      string
		egressMTU int
	}{
		{"openwrt-address-list-1280", "openwrt-addr", 1280},
		{"openwrt-dns-whitelist-1280", "openwrt-dns", 1280},
		{"linux-routed-1380", "linux-addr", 1380},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runPacketLengthCase(t, tc.mode, tc.egressMTU)
		})
	}
}

func runPacketLengthCase(t *testing.T, mode string, egressMTU int) {
	t.Helper()
	type nsProc struct {
		cmd *exec.Cmd
		pid int
	}
	spawnNS := func(label string) nsProc {
		cmd := exec.Command("unshare", "-n", "sleep", "120")
		if err := cmd.Start(); err != nil {
			t.Fatalf("spawn %s ns: %v", label, err)
		}
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		})
		// Wait until child has entered its own netns.
		selfNS, _ := os.Readlink("/proc/self/ns/net")
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			childNS, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", cmd.Process.Pid))
			if err == nil && childNS != selfNS {
				return nsProc{cmd: cmd, pid: cmd.Process.Pid}
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("%s ns did not separate in time", label)
		return nsProc{}
	}
	nsRun := func(p nsProc, stdin, prog string, args ...string) string {
		t.Helper()
		full := append([]string{"-t", strconv.Itoa(p.pid), "-n", prog}, args...)
		cmd := exec.CommandContext(t.Context(), "nsenter", full...)
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("nsenter %v failed: %v\n%s", full, err, out)
		}
		return string(out)
	}
	nsStart := func(p nsProc, helperMode, src, target string) (*exec.Cmd, *bytes.Buffer) {
		t.Helper()
		var buf bytes.Buffer
		cmd := exec.CommandContext(t.Context(), "nsenter", "-t", strconv.Itoa(p.pid), "-n", os.Args[0], "-test.run=^TestPacketLengthHelper$")
		cmd.Env = append(os.Environ(), "SWY_PLEN_HELPER="+helperMode, "SWY_PLEN_SRC="+src, "SWY_PLEN_TARGET="+target)
		cmd.Stdout = &buf
		cmd.Stderr = &buf
		if err := cmd.Start(); err != nil {
			t.Fatalf("start helper %s: %v", helperMode, err)
		}
		return cmd, &buf
	}
	nsRunHelper := func(p nsProc, helperMode, src, target string) string {
		t.Helper()
		cmd, buf := nsStart(p, helperMode, src, target)
		if err := cmd.Wait(); err != nil {
			t.Fatalf("helper %s failed: %v\n%s", helperMode, err, buf.String())
		}
		return buf.String()
	}

	cli := spawnNS("cli")
	rtr := spawnNS("rtr")
	pol := spawnNS("pol")
	def := spawnNS("def")

	mustHost := func(name string, args ...string) {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), name, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v failed: %v\n%s", name, args, err, out)
		}
	}
	wire := func(a nsProc, aName string, aMTU int, b nsProc, bName string, bMTU int) {
		mustHost("ip", "link", "add", aName, "type", "veth", "peer", "name", bName)
		mustHost("ip", "link", "set", aName, "netns", strconv.Itoa(a.pid))
		mustHost("ip", "link", "set", bName, "netns", strconv.Itoa(b.pid))
		nsRun(a, "", "ip", "link", "set", aName, "mtu", strconv.Itoa(aMTU), "up")
		nsRun(b, "", "ip", "link", "set", bName, "mtu", strconv.Itoa(bMTU), "up")
	}

	for _, n := range []nsProc{cli, rtr, pol, def} {
		nsRun(n, "", "ip", "link", "set", "lo", "up")
	}
	wire(cli, "vcli0", 1500, rtr, "vrlan0", 1500)
	wire(rtr, "vrpol0", egressMTU, pol, "vpol0", egressMTU)
	wire(rtr, "vrdef0", 1500, def, "vdef0", 1500)

	// Addresses (documentation / benchmarking ranges only).
	nsRun(cli, "", "ip", "addr", "add", "198.18.1.2/24", "dev", "vcli0")
	nsRun(cli, "", "ip", "route", "add", "default", "via", "198.18.1.1")

	nsRun(rtr, "", "ip", "addr", "add", "198.18.1.1/24", "dev", "vrlan0")
	nsRun(rtr, "", "ip", "addr", "add", "198.18.2.1/24", "dev", "vrpol0")
	nsRun(rtr, "", "ip", "addr", "add", "198.18.3.1/24", "dev", "vrdef0")
	nsRun(rtr, "", "sysctl", "-qw",
		"net.ipv4.ip_forward=1",
		"net.ipv4.conf.all.rp_filter=0",
		"net.ipv4.conf.default.rp_filter=0",
		"net.ipv4.conf.vrlan0.rp_filter=0",
		"net.ipv4.conf.vrpol0.rp_filter=0",
		"net.ipv4.conf.vrdef0.rp_filter=0",
	)
	// Default route on router points to default_egress; policy table 10001 points to policy_egress.
	// Table 10002 explicitly routes to default_egress for the 2-rule ordered DNS fallback check.
	nsRun(rtr, "", "ip", "route", "add", "default", "via", "198.18.3.2", "dev", "vrdef0")
	nsRun(rtr, "", "ip", "route", "add", "default", "via", "198.18.2.2", "dev", "vrpol0", "table", "10001")
	nsRun(rtr, "", "ip", "rule", "add", "priority", "80", "fwmark", "0x10000/0xff0000", "lookup", "10001")
	nsRun(rtr, "", "ip", "rule", "add", "priority", "81", "fwmark", "0x10000/0xff0000", "unreachable")
	nsRun(rtr, "", "ip", "route", "add", "default", "via", "198.18.3.2", "dev", "vrdef0", "table", "10002")
	nsRun(rtr, "", "ip", "rule", "add", "priority", "82", "fwmark", "0x20000/0xff0000", "lookup", "10002")
	nsRun(rtr, "", "ip", "rule", "add", "priority", "83", "fwmark", "0x20000/0xff0000", "unreachable")

	// Both exit nodes hold 203.0.113.50/32 so any leak to default_egress is immediately counted.
	nsRun(pol, "", "ip", "addr", "add", "198.18.2.2/24", "dev", "vpol0")
	nsRun(pol, "", "ip", "addr", "add", "203.0.113.50/32", "dev", "lo")
	nsRun(pol, "", "ip", "route", "add", "default", "via", "198.18.2.1")

	nsRun(def, "", "ip", "addr", "add", "198.18.3.2/24", "dev", "vdef0")
	nsRun(def, "", "ip", "addr", "add", "203.0.113.50/32", "dev", "lo")
	nsRun(def, "", "ip", "route", "add", "default", "via", "198.18.3.1")
	nsRun(def, "table inet leakchk {\n  counter leak_cnt {}\n  chain in { type filter hook input priority 0; policy accept; ip daddr 203.0.113.50 counter name leak_cnt; }\n}\n", "nft", "-f", "-")

	// Compile production rules and load into router.
	loadRules(t, mode, egressMTU, func(stdin, prog string, args ...string) string {
		return nsRun(rtr, stdin, prog, args...)
	})

	// 1. 1500-byte IPv4 DF=0 packet must fragment onto policy egress and reach receiver intact.
	recvCmd, recvBuf := nsStart(pol, "recv-udp", "", "")
	time.Sleep(150 * time.Millisecond)
	nsRunHelper(cli, "send-udp-df0", "198.18.1.2", "203.0.113.50")
	if err := recvCmd.Wait(); err != nil {
		t.Fatalf("DF=0 packet did not arrive on policy egress: %v\n%s\nrtr nft:\n%s", err, recvBuf.String(), nsRun(rtr, "", "nft", "list", "ruleset"))
	}
	if !strings.Contains(recvBuf.String(), "RECV_UDP=1472") {
		t.Fatalf("unexpected DF=0 receive output: %s", recvBuf.String())
	}

	// 2. 1500-byte IPv4 DF=1 packet must return ICMP Fragmentation Needed with policy egress MTU.
	df1Out := nsRunHelper(cli, "send-udp-df1", "198.18.1.2", "203.0.113.50")
	wantICMP := fmt.Sprintf("ICMP_FRAG_NEEDED=3/4 MTU=%d", egressMTU)
	if !strings.Contains(df1Out, wantICMP) {
		t.Fatalf("expected %q, got %q", wantICMP, df1Out)
	}

	// 3. 32 KiB TCP transfer from 1500-MTU LAN client through smaller-MTU egress must succeed.
	srvCmd, srvBuf := nsStart(pol, "tcp-srv", "", "")
	time.Sleep(150 * time.Millisecond)
	nsRunHelper(cli, "tcp-cli", "198.18.1.2", "203.0.113.50")
	if err := srvCmd.Wait(); err != nil {
		t.Fatalf("TCP transfer over smaller-MTU policy egress failed: %v\n%s", err, srvBuf.String())
	}
	if !strings.Contains(srvBuf.String(), "TCP_RECV=32768") {
		t.Fatalf("unexpected TCP receive output: %s", srvBuf.String())
	}

	// 4. Confirm zero packets leaked to default_egress and unmatched drop counter stayed 0.
	leakOut := nsRun(def, "", "nft", "list", "counter", "inet", "leakchk", "leak_cnt")
	if !strings.Contains(leakOut, "packets 0 ") {
		t.Fatalf("packet leaked to default egress: %s", leakOut)
	}
	if mode == "openwrt-addr" || mode == "openwrt-dns" {
		chain := "swy_roles"
		if mode == "openwrt-dns" {
			chain = "swy_dns"
		}
		chainOut := nsRun(rtr, "", "nft", "list", "chain", "inet", "fw4", chain)
		for _, line := range strings.Split(chainOut, "\n") {
			if strings.Contains(line, ":unmatched:") && !strings.Contains(line, "packets 0 ") {
				t.Fatalf("unexpected unmatched drop on %s: %s", chain, line)
			}
		}
	}
}

func loadRules(t *testing.T, mode string, egressMTU int, run func(stdin, prog string, args ...string) string) {
	t.Helper()
	parse := netip.MustParsePrefix
	scope := domain.LinuxBlockScope{
		SchemaVersion:          domain.LinuxBlockScopeVersion,
		InternetDestinations:   []netip.Prefix{parse("0.0.0.0/0")},
		InternalDestinations:   []netip.Prefix{},
		ManagementDestinations: []netip.Prefix{},
	}
	switch mode {
	case "openwrt-addr":
		model := compiler.OpenWrtPolicyModel{
			NodeID: "node", NamespaceID: "root", OwnerTenant: "tenant",
			Distribution: "ImmortalWrt", SystemVersion: "24.10.4", Target: "x86/64", NFTVersion: "1.1.1",
			Lease:                domain.OpenWrtForwardLease{LeaseID: "roles", NetworkInterface: "lan"},
			ForwardingBaseDigest: strings.Repeat("a", 64), ClassifierBaseDigest: strings.Repeat("b", 64),
			Scope:   &scope,
			Sources: []domain.LinuxForwardBlock{{SubjectID: "client", Interface: "vrlan0", Source: parse("198.18.1.2/32")}},
			Egresses: []compiler.OpenWrtPolicyEgress{{
				ID: "pol", LeaseID: "pol", Interface: "vrpol0", Gateway: netip.MustParseAddr("198.18.2.2"),
				Mark: 0x10000, Mask: 0xff0000, Table: 10001, LookupPriority: 80, TerminalPriority: 81, MaxPacketBytes: uint32(egressMTU),
			}},
		}
		policy := domain.Policy{
			Default: &domain.Action{Kind: domain.ActionBlock},
			Rules: []domain.Rule{{
				ID: "pol-rule", Order: 1,
				Match:  domain.Match{Destinations: []netip.Prefix{parse("203.0.113.50/32")}},
				Action: domain.Action{Kind: domain.ActionRoute, Egress: "pol"},
			}},
		}
		prog, err := compiler.CompileOpenWrtPolicyProgram("tenant", policy, model)
		if err != nil {
			t.Fatal(err)
		}
		text, err := compiler.RenderOpenWrtPolicy(prog)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(text), "meta length") {
			t.Fatalf("rendered OpenWrt policy unexpectedly contains meta length:\n%s", text)
		}
		nft := "table inet fw4 {\n" + string(text) +
			"\tchain swy_hook_pre { type filter hook prerouting priority mangle; policy accept; jump swy_roles_cls; }\n" +
			"\tchain swy_hook_fwd { type filter hook forward priority filter; policy accept; jump swy_roles; }\n" +
			"\tchain swy_hook_mss { type filter hook forward priority mangle; policy accept; oifname \"vrpol0\" tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu; }\n}\n"
		run(nft, "nft", "-f", "-")
	case "openwrt-dns":
		node := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "root"}
		resolver := domain.DNSResolverScope{Node: node, IngressPointID: "lan", ResolverID: "mosdns", Generation: 1}
		wlMatcher, err := compiler.NewDNSDomainMatcher(domain.DNSDomainGroup{
			Version: domain.DNSGroupVersion{TenantID: "tenant", LibraryID: "lib", GroupID: "whitelist", Revision: 1},
			Include: []domain.DNSDomainPattern{{Kind: domain.DNSSuffix, Name: "whitelist.test"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		fbMatcher, err := compiler.NewDNSDomainMatcher(domain.DNSDomainGroup{
			Version: domain.DNSGroupVersion{TenantID: "tenant", LibraryID: "lib", GroupID: "fallback", Revision: 1},
			Include: []domain.DNSDomainPattern{{Kind: domain.DNSSuffix, Name: "fallback.test"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		wlGrp, fbGrp := wlMatcher.Group(), fbMatcher.Group()
		dns := &domain.OpenWrtDNSPolicy{
			Scope: resolver, IngressDevice: "vrlan0", ResponseSequence: "response", TimeoutSeconds: 3600,
			ClientNetworks:   []netip.Prefix{parse("198.18.1.2/32")},
			Group:            wlGrp,
			AdditionalGroups: []domain.DNSDomainGroup{fbGrp},
			Routes: []domain.LinuxDNSBinding{
				{SubjectID: "client", RuleID: "whitelist", Group: wlGrp.Version},
				{SubjectID: "client", RuleID: "fallback", Group: fbGrp.Version},
			},
			RuleOrder: []string{"whitelist", "fallback"},
		}
		model := compiler.OpenWrtPolicyModel{
			NodeID: "node", NamespaceID: "root", OwnerTenant: "tenant",
			Distribution: "ImmortalWrt", SystemVersion: "24.10.4", Target: "x86/64", NFTVersion: "1.1.1",
			Lease:                domain.OpenWrtForwardLease{LeaseID: "dns", NetworkInterface: "lan"},
			ForwardingBaseDigest: strings.Repeat("a", 64), ClassifierBaseDigest: strings.Repeat("b", 64),
			Scope:   &scope,
			Sources: []domain.LinuxForwardBlock{{SubjectID: "client", Interface: "vrlan0", Source: parse("198.18.1.2/32")}},
			DNS:     dns,
			Egresses: []compiler.OpenWrtPolicyEgress{
				{
					ID: "pol", LeaseID: "pol", Interface: "vrpol0", Gateway: netip.MustParseAddr("198.18.2.2"),
					Mark: 0x10000, Mask: 0xff0000, Table: 10001, LookupPriority: 80, TerminalPriority: 81, MaxPacketBytes: uint32(egressMTU),
				},
				{
					ID: "def", LeaseID: "def", Interface: "vrdef0", Gateway: netip.MustParseAddr("198.18.3.2"),
					Mark: 0x20000, Mask: 0xff0000, Table: 10002, LookupPriority: 82, TerminalPriority: 83, MaxPacketBytes: 1500,
				},
			},
		}
		policy := domain.Policy{
			Default: &domain.Action{Kind: domain.ActionBlock},
			Rules: []domain.Rule{
				{
					ID: "whitelist", Order: 1,
					Match:  domain.Match{Destinations: []netip.Prefix{parse("0.0.0.0/0")}},
					Action: domain.Action{Kind: domain.ActionRoute, Egress: "pol"},
				},
				{
					ID: "fallback", Order: 2,
					Match:  domain.Match{Destinations: []netip.Prefix{parse("0.0.0.0/0")}},
					Action: domain.Action{Kind: domain.ActionRoute, Egress: "def"},
				},
			},
		}
		prog, err := compiler.CompileOpenWrtPolicyProgram("tenant", policy, model)
		if err != nil {
			t.Fatal(err)
		}
		text, err := compiler.RenderOpenWrtPolicy(prog)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(text), "meta length") {
			t.Fatalf("rendered OpenWrt DNS policy unexpectedly contains meta length:\n%s", text)
		}
		wlSet, _ := compiler.OpenWrtDNSSetIdentity(domain.DNSAddressSetKey{Resolver: resolver, Group: wlGrp.Version, Family: domain.PathIPv4})
		fbSet, _ := compiler.OpenWrtDNSSetIdentity(domain.DNSAddressSetKey{Resolver: resolver, Group: fbGrp.Version, Family: domain.PathIPv4})
		// Populate the test destination in both sets so any length bypass of
		// whitelist would actively route into fallback (def) and trip leak_cnt.
		nft := "table inet fw4 {\n" + string(text) +
			"\tchain swy_hook_pre { type filter hook prerouting priority mangle; policy accept; jump swy_dns_cls; }\n" +
			"\tchain swy_hook_fwd { type filter hook forward priority filter; policy accept; jump swy_dns; }\n" +
			"\tchain swy_hook_mss { type filter hook forward priority mangle; policy accept; oifname \"vrpol0\" tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu; }\n}\n" +
			fmt.Sprintf("add element inet fw4 %s { 203.0.113.50 timeout 3600s }\n", wlSet) +
			fmt.Sprintf("add element inet fw4 %s { 203.0.113.50 timeout 3600s }\n", fbSet)
		run(nft, "nft", "-f", "-")
	case "linux-addr":
		program := domain.LinuxRoutedProgram{
			NodeID: "node", NamespaceID: "root", NFTVersion: "1.1.7", GuardNextHop: true,
			Prerouting:     domain.LinuxRouteChain{Table: "owned", Chain: "classify", LeaseID: "classify", BaseDigest: strings.Repeat("a", 64)},
			Forwarding:     domain.LinuxRouteChain{Table: "owned", Chain: "guard", LeaseID: "guard", BaseDigest: strings.Repeat("b", 64)},
			ManagedSources: []domain.LinuxForwardBlock{{SubjectID: "client", Interface: "vrlan0", Source: parse("198.18.1.2/32")}},
			Routes: []domain.LinuxRouteSelection{{
				SubjectID: "client", RuleID: "pol-rule", EgressID: "pol", EgressLeaseID: "pol",
				Source: netip.MustParseAddr("198.18.1.2"), Destination: netip.MustParseAddr("203.0.113.50"),
				Ingress: "vrlan0", Egress: "vrpol0", Gateway: netip.MustParseAddr("198.18.2.2"),
				Mark: 0x10000, Mask: 0xff0000, Table: 10001, LookupPriority: 80, TerminalPriority: 81, MaxPacketBytes: uint32(egressMTU),
			}},
			DevicePolicy: &domain.LinuxRoutedDevicePolicy{Scope: scope},
		}
		fwd, pre, err := compiler.RenderLinuxHostRouteNFT(program)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(fwd), `"key":"length"`) || strings.Contains(string(pre), `"key":"length"`) {
			t.Fatalf("rendered Linux routed batch unexpectedly contains length filter:\nfwd=%s\npre=%s", fwd, pre)
		}
		skeleton := "table inet owned {\n" +
			"\tchain classify { type filter hook prerouting priority mangle; policy accept; }\n" +
			"\tchain guard { type filter hook forward priority filter; policy accept; }\n" +
			"\tchain mss { type filter hook forward priority mangle; policy accept; oifname \"vrpol0\" tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu; }\n}\n"
		run(skeleton, "nft", "-f", "-")
		run(string(fwd), "nft", "-j", "-f", "-")
		run(string(pre), "nft", "-j", "-f", "-")
	default:
		t.Fatalf("unknown mode %q", mode)
	}
}

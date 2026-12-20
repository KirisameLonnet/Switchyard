//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"

	"switchyard/internal/agent"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
)

const (
	domainDefaultState = "/tmp/swy-domain-state.json"
	domainJournalDir   = "/etc/switchyard/fw4-journal"
	domainJournalFile  = "/etc/switchyard/fw4-journal/policy.json"
	domainLeaseID      = "roles"
	domainGateListen   = "127.0.0.1:5336"
	domainPlainUp      = "127.0.0.1:5355"
	domainProtectedUp  = "203.0.113.53:53"
	domainClaudeAns    = "203.0.113.7"
	domainUUAns        = "198.19.61.7"
	domainClientIP     = "10.20.0.11"
	domainClientPrefix = "10.20.0.11/32"
)

type domainLabState struct {
	Mode        string                                   `json:"mode"`
	BootID      string                                   `json:"bootId"`
	Preparation openwrt.PolicyPreparation                `json:"preparation"`
	Result      openwrt.FW4RoutedInstallationObservation `json:"result"`
	Permit      domain.InitialBlockPermit                `json:"permit"`
	Management  string                                   `json:"management"`
	Marks       []domain.DNSClassMarkRoute               `json:"marks,omitempty"`
	Sink        *domain.DNSClassSink                     `json:"sink,omitempty"`
	Selectors   []domain.LinuxSelectorGroup              `json:"selectors,omitempty"`
	DNSGate     *domain.OpenWrtDNSGate                   `json:"dnsGate,omitempty"`
	SetNames    map[string]string                        `json:"setNames,omitempty"`
}

func runDomainCommand(command string, f map[string]string) (bool, error) {
	switch command {
	case "dns-upstream":
		return true, runDNSUpstream(f)
	case "mosdns-stub":
		return true, runMosDNSStub(os.Args[2:])
	case "openwrt-domain-setup":
		return true, openWrtDomainSetup(f)
	case "openwrt-domain-serve":
		return true, openWrtDomainServe(f)
	case "openwrt-domain-switch":
		return true, openWrtDomainSwitch(f)
	case "openwrt-domain-drop":
		return true, openWrtDomainDrop(f)
	case "openwrt-domain-query":
		return true, openWrtDomainQuery(f)
	case "openwrt-domain-sink-check":
		return true, openWrtDomainSinkCheck(f)
	case "openwrt-domain-sink-remove":
		return true, openWrtDomainSinkRemove(f)
	case "openwrt-domain-refresh-boot":
		return true, openWrtDomainRefreshBoot(f)
	case "openwrt-domain-restore":
		return true, openWrtDomainRestore(f)
	case "openwrt-domain-set-show":
		return true, openWrtDomainSetShow(f)
	case "udp-send":
		return true, runUDPSend(f)
	}
	return false, nil
}

func init() {
	if filepath.Base(os.Args[0]) == "mosdns" || (len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "start")) {
		if err := runMosDNSStub(os.Args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
}

func runMosDNSStub(args []string) error {
	if len(args) > 0 && args[0] == "version" {
		fmt.Println("v5.3.3")
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	return nil
}

func runDNSUpstream(f map[string]string) error {
	listenAddr := defaultFlag(f, "listen", "0.0.0.0:53")
	answerIP := netip.MustParseAddr(defaultFlag(f, "answer", domainClaudeAns)).As4()
	answerMap := map[string][4]byte{}
	if rawMap := strings.TrimSpace(f["answer-map"]); rawMap != "" {
		for _, entry := range strings.Split(rawMap, ",") {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				continue
			}
			k, v, ok := strings.Cut(entry, "=")
			if !ok {
				return fmt.Errorf("invalid --answer-map entry %q", entry)
			}
			key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(k), "."))
			if key == "" {
				return fmt.Errorf("empty domain in --answer-map entry %q", entry)
			}
			addr, err := netip.ParseAddr(strings.TrimSpace(v))
			if err != nil || !addr.Is4() {
				return fmt.Errorf("invalid IPv4 address in --answer-map entry %q", entry)
			}
			answerMap[key] = addr.As4()
		}
	}
	truncPrefix := f["tcp-trunc-prefix"]
	logPath := f["log"]
	id := defaultFlag(f, "id", "upstream")
	logLine := func(proto, qname string, truncated bool) {
		line := fmt.Sprintf("%s %s %s %s trunc=%t\n", time.Now().UTC().Format(time.RFC3339Nano), id, proto, qname, truncated)
		if logPath != "" {
			if lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
				_, _ = lf.WriteString(line)
				_ = lf.Close()
			}
		}
	}
	buildReply := func(raw []byte, isTCP bool) ([]byte, string, bool) {
		var q dnsmessage.Message
		if err := q.Unpack(raw); err != nil || len(q.Questions) != 1 {
			return nil, "", false
		}
		qname := q.Questions[0].Name.String()
		q.Response, q.RecursionAvailable = true, true
		trunc := !isTCP && truncPrefix != "" && strings.HasPrefix(qname, truncPrefix)
		if trunc {
			q.Truncated = true
		} else if q.Questions[0].Type == dnsmessage.TypeA {
			replyIP := answerIP
			if mapped, ok := answerMap[strings.ToLower(strings.TrimSuffix(qname, "."))]; ok {
				replyIP = mapped
			}
			q.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: replyIP},
			}}
		}
		packed, err := q.Pack()
		if err != nil {
			return nil, qname, trunc
		}
		return packed, qname, trunc
	}
	pc, err := net.ListenPacket("udp4", listenAddr)
	if err != nil {
		return err
	}
	defer pc.Close()
	ln, err := net.Listen("tcp4", listenAddr)
	if err != nil {
		return err
	}
	defer ln.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		_ = pc.Close()
		_ = ln.Close()
	}()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				var prefix [2]byte
				if _, err := io.ReadFull(c, prefix[:]); err != nil {
					return
				}
				buf := make([]byte, int(prefix[0])<<8|int(prefix[1]))
				if _, err := io.ReadFull(c, buf); err != nil {
					return
				}
				reply, qname, trunc := buildReply(buf, true)
				logLine("tcp", qname, trunc)
				if reply != nil {
					pkt := append([]byte{byte(len(reply) >> 8), byte(len(reply))}, reply...)
					_, _ = c.Write(pkt)
				}
			}(conn)
		}
	}()
	buf := make([]byte, 2048)
	for {
		n, peer, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		reply, qname, trunc := buildReply(buf[:n], false)
		logLine("udp", qname, trunc)
		if reply != nil {
			_, _ = pc.WriteTo(reply, peer)
		}
	}
}

func runUDPSend(f map[string]string) error {
	to := f["to"]
	if to == "" {
		return errors.New("--to is required")
	}
	d := net.Dialer{Timeout: 2 * time.Second}
	if src := f["src"]; src != "" {
		d.LocalAddr = &net.UDPAddr{IP: net.ParseIP(src)}
	}
	conn, err := d.Dial("udp4", to)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte(defaultFlag(f, "payload", "swy-domain-probe")))
	return err
}

func openWrtBootID() (string, error) {
	raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

func domainEgressSpecs() map[string]struct {
	egress  compiler.OpenWrtPolicyEgress
	network string
} {
	return map[string]struct {
		egress  compiler.OpenWrtPolicyEgress
		network string
	}{
		"tun4": {
			network: "tun4",
			egress: compiler.OpenWrtPolicyEgress{
				ID: "tun4", LeaseID: "tun4", Interface: "tun4",
				Gateway: netip.MustParseAddr("172.30.4.1"),
				Mark:    0x10000, Mask: 0xff0000, Table: 10004,
				LookupPriority: 84, TerminalPriority: 85, MaxPacketBytes: 1380,
			},
		},
		"tun5": {
			network: "tun5",
			egress: compiler.OpenWrtPolicyEgress{
				ID: "tun5", LeaseID: "tun5", Interface: "tun5",
				Gateway: netip.MustParseAddr("172.30.5.1"),
				Mark:    0x20000, Mask: 0xff0000, Table: 10005,
				LookupPriority: 86, TerminalPriority: 87, MaxPacketBytes: 1380,
			},
		},
		"wan": {
			network: "wan",
			egress: compiler.OpenWrtPolicyEgress{
				ID: "wan", LeaseID: "wan", Interface: "eth1",
				Gateway: netip.MustParseAddr("198.18.10.1"),
				Mark:    0x30000, Mask: 0xff0000, Table: 10003,
				LookupPriority: 82, TerminalPriority: 83, MaxPacketBytes: 1500,
			},
		},
	}
}

func buildDomainPaths(nsDev, nsIno uint64, program domain.OpenWrtPolicyProgram) []domain.OpenWrtPolicyRouteLease {
	specs := domainEgressSpecs()
	paths := make([]domain.OpenWrtPolicyRouteLease, 0, len(program.Routing.Routes))
	for _, r := range program.Routing.Routes {
		spec := specs[r.EgressID]
		dest, _ := program.Routing.RouteDestinationSample(r)
		packet := domain.NativeRoutePacket{
			Source:      r.Source,
			Destination: dest,
			Gateway:     r.Gateway,
			DeviceRoute: r.DeviceRoute,
		}
		if r.DestinationLast.IsValid() {
			packet.DestinationLast = domain.NativeDestinationBound{Addr: r.DestinationLast}
		}
		sec := &domain.OpenWrtPathSections{
			Lookup:   "swy_" + r.EgressID + "_lk",
			Terminal: "swy_" + r.EgressID + "_tm",
			Route:    "swy_" + r.EgressID + "_rt",
		}
		paths = append(paths, domain.OpenWrtPolicyRouteLease{
			IngressNetwork: "lan",
			Path: domain.OpenWrtNativeRouteLease{
				Forward:       program.Lease,
				EgressNetwork: spec.network,
				IPv4:          sec,
				Native: domain.NativeRouteLease{
					Device:           nsDev,
					Inode:            nsIno,
					Ingress:          r.Ingress,
					Egress:           r.Egress,
					Mark:             r.Mark,
					Mask:             r.Mask,
					Table:            r.Table,
					LookupPriority:   r.LookupPriority,
					TerminalPriority: r.TerminalPriority,
					Packets:          []domain.NativeRoutePacket{packet},
				},
				Reply: &domain.OpenWrtReplyPrefixes{
					IPv4: netip.MustParsePrefix("10.20.0.0/24"),
				},
			},
		})
	}
	return paths
}

func hexDigest(label string) string {
	sum := sha256.Sum256([]byte(label))
	return hex.EncodeToString(sum[:])
}

func mergeNonOverlappingIPv4Prefixes(groups ...[]netip.Prefix) []netip.Prefix {
	var all []netip.Prefix
	for _, g := range groups {
		for _, p := range g {
			if p.IsValid() && p.Addr().Is4() {
				all = append(all, p.Masked())
			}
		}
	}
	// Wider prefixes first so any narrower duplicate/subnet is dropped cleanly.
	slices.SortFunc(all, func(a, b netip.Prefix) int {
		if n := a.Bits() - b.Bits(); n != 0 {
			return n
		}
		return a.Addr().Compare(b.Addr())
	})
	out := make([]netip.Prefix, 0, len(all))
	for _, p := range all {
		overlaps := false
		for _, existing := range out {
			if p.Overlaps(existing) {
				overlaps = true
				break
			}
		}
		if !overlaps {
			out = append(out, p)
		}
	}
	return out
}

func stripFW4InfoLines(s string) string {
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[I] ") || strings.HasPrefix(trimmed, "[!] ") {
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

func openWrtDomainSetup(f map[string]string) error {
	mode := defaultFlag(f, "mode", "claude-uu")
	statePath := defaultFlag(f, "state", domainDefaultState)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	var ns unix.Stat_t
	if err := unix.Stat("/proc/1/ns/net", &ns); err != nil {
		return err
	}
	lease := domain.OpenWrtForwardLease{LeaseID: domainLeaseID, NetworkInterface: "lan"}
	anchor, err := openwrt.ObservePolicyAnchor(ctx, lease)
	if err != nil {
		return fmt.Errorf("observe policy anchor: %w", err)
	}
	specs := domainEgressSpecs()
	clientPrefix := netip.MustParsePrefix(domainClientPrefix)
	scope := domain.LinuxBlockScope{
		SchemaVersion:          domain.LinuxBlockScopeVersion,
		InternetDestinations:   []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		InternalDestinations:   []netip.Prefix{},
		ManagementDestinations: []netip.Prefix{},
	}
	nodeScope := domain.NodeRecoveryScope{TenantID: labTenant, NodeID: "dorm", NamespaceID: labNS}
	model := compiler.OpenWrtPolicyModel{
		Scope:                &scope,
		NodeID:               "dorm",
		NamespaceID:          labNS,
		OwnerTenant:          labTenant,
		Distribution:         "ImmortalWrt",
		SystemVersion:        "24.10.4",
		Target:               "x86/64",
		NFTVersion:           anchor.NFTVersion,
		Lease:                lease,
		ForwardingBaseDigest: anchor.Forward.ActiveChainDigest,
		ClassifierBaseDigest: anchor.ClassifierDigest,
		Sources: []domain.LinuxForwardBlock{{
			SubjectID: "dorm-client", Interface: "br-lan", Source: clientPrefix,
		}},
		Egresses: []compiler.OpenWrtPolicyEgress{
			specs["tun4"].egress,
			specs["tun5"].egress,
			specs["wan"].egress,
		},
	}

	var policy domain.Policy
	var dnsResolver *domain.OpenWrtDNSResolverProfile
	setNames := map[string]string{}

	switch mode {
	case "claude-uu":
		claudeMatcher, err := compiler.NewDNSDomainMatcher(domain.DNSDomainGroup{
			Version: domain.DNSGroupVersion{TenantID: labTenant, LibraryID: "takeover", GroupID: "claude", Revision: 1},
			Include: []domain.DNSDomainPattern{{Kind: domain.DNSSuffix, Name: "claude.test"}},
		})
		if err != nil {
			return err
		}
		uuMatcher, err := compiler.NewDNSDomainMatcher(domain.DNSDomainGroup{
			Version: domain.DNSGroupVersion{TenantID: labTenant, LibraryID: "takeover", GroupID: "uu", Revision: 1},
			Include: []domain.DNSDomainPattern{{Kind: domain.DNSSuffix, Name: "uu.test"}},
		})
		if err != nil {
			return err
		}
		claudeGroup := claudeMatcher.Group()
		uuGroup := uuMatcher.Group()
		resolver := domain.DNSResolverScope{
			Node: nodeScope, IngressPointID: "lan", ResolverID: "mosdns", Generation: 1,
		}
		listen := netip.MustParseAddrPort(defaultFlag(f, "listen", domainGateListen))
		plainUp := netip.MustParseAddrPort(defaultFlag(f, "upstream", domainPlainUp))
		protUp := netip.MustParseAddrPort(defaultFlag(f, "protected-upstream", domainProtectedUp))
		sink := &domain.DNSClassSink{Device: "swysink", Table: 200, Priority: 90}
		gate := &domain.OpenWrtDNSGate{
			Listen:            listen,
			Upstream:          plainUp,
			ProtectedUpstream: protUp,
			Forwarders:        []netip.Addr{netip.MustParseAddr("127.0.0.1")},
			UpstreamBindings: []domain.DNSClassUpstreamBinding{
				{Group: claudeGroup.Version, Mark: 0x400000, Mask: 0xff0000},
				{Group: uuGroup.Version, Mark: 0x500000, Mask: 0xff0000},
			},
			UpstreamSink: sink,
		}
		dns := &domain.OpenWrtDNSPolicy{
			Gate:             gate,
			Scope:            resolver,
			IngressDevice:    "br-lan",
			ResponseSequence: "checked_response",
			ClientNetworks:   []netip.Prefix{clientPrefix},
			TimeoutSeconds:   30,
			Group:            claudeGroup,
			AdditionalGroups: []domain.DNSDomainGroup{uuGroup},
			RuleOrder:        []string{"claude", "uu"},
			Routes: []domain.LinuxDNSBinding{
				{SubjectID: "dorm-client", RuleID: "claude", Group: claudeGroup.Version},
				{SubjectID: "dorm-client", RuleID: "uu", Group: uuGroup.Version},
			},
		}
		model.DNS = dns
		dnsResolver = &domain.OpenWrtDNSResolverProfile{
			Gate: gate, Scope: resolver, IngressDevice: "br-lan",
			ResponseSequence: "checked_response", TimeoutSeconds: 30,
		}
		policy = domain.Policy{
			Default: &domain.Action{Kind: domain.ActionBlock},
			Rules: []domain.Rule{
				{
					ID: "claude", Order: 1,
					Match:  domain.Match{Destinations: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}},
					Action: domain.Action{Kind: domain.ActionRoute, Egress: "tun4", Alternatives: []string{"tun5"}},
				},
				{
					ID: "uu", Order: 2,
					Match:  domain.Match{Destinations: []netip.Prefix{netip.MustParsePrefix("198.19.61.0/24")}},
					Action: domain.Action{Kind: domain.ActionRoute, Egress: "wan"},
				},
			},
		}
		claudeSet, _ := compiler.OpenWrtDNSSetIdentity(domain.DNSAddressSetKey{Resolver: resolver, Group: claudeGroup.Version, Family: domain.PathIPv4})
		uuSet, _ := compiler.OpenWrtDNSSetIdentity(domain.DNSAddressSetKey{Resolver: resolver, Group: uuGroup.Version, Family: domain.PathIPv4})
		setNames["claude"] = claudeSet
		setNames["uu"] = uuSet
	case "tunnel":
		scope.InternalDestinations = mergeNonOverlappingIPv4Prefixes([]netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/8"),
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("127.0.0.0/8"),
			netip.MustParsePrefix("169.254.0.0/16"),
			netip.MustParsePrefix("172.16.0.0/12"),
			netip.MustParsePrefix("192.168.0.0/16"),
			netip.MustParsePrefix("224.0.0.0/4"),
			netip.MustParsePrefix("240.0.0.0/4"),
		}, anchor.LocalDestinations)
		var canonErr error
		scope, canonErr = scope.Canonical()
		if canonErr != nil {
			return fmt.Errorf("canonical tunnel scope: %w", canonErr)
		}
		model.Scope = &scope
		policy = domain.Policy{
			Default: &domain.Action{Kind: domain.ActionBlock},
			Rules: []domain.Rule{
				{
					ID: "all-tunnel", Order: 1,
					Match:  domain.Match{Destinations: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}},
					Action: domain.Action{Kind: domain.ActionRoute, Egress: "tun4", Alternatives: []string{"tun5"}},
				},
			},
		}
	default:
		return fmt.Errorf("unknown mode %q", mode)
	}

	program, err := compiler.CompileOpenWrtPolicyProgram(labTenant, policy, model)
	if err != nil {
		return fmt.Errorf("compile openwrt policy (%s): %w", mode, err)
	}
	paths := buildDomainPaths(uint64(ns.Dev), ns.Ino, program)
	candidate := openwrt.PolicyCandidate{
		NamespaceDevice: uint64(ns.Dev),
		NamespaceInode:  ns.Ino,
		Program:         program,
		Paths:           paths,
	}
	prep, err := openwrt.PreparePolicy(ctx, candidate)
	if err != nil {
		if frag, rerr := compiler.RenderOpenWrtPolicy(program); rerr == nil {
			fmt.Fprintf(os.Stderr, "--- RENDERED FRAGMENT ---\n%s\n--- END FRAGMENT ---\n", string(frag))
			if fw4Out, ferr := runCmd("/sbin/fw4", "", "print"); ferr == nil {
				target := "include \"/etc/switchyard/fw4.d/swy_" + domainLeaseID + "_defs.nft\""
				if strings.Contains(fw4Out, target) {
					cand := stripFW4InfoLines(strings.Replace(fw4Out, target, string(frag), 1))
					if nft, nerr := findNFT(); nerr == nil {
						if _, cerr := runCmd(nft, cand, "-c", "-f", "-"); cerr != nil {
							fmt.Fprintf(os.Stderr, "--- NFT CHECK ERR ---\n%s\n--- END NFT CHECK ERR ---\n", cerr)
						}
					}
				}
			}
		}
		return fmt.Errorf("prepare openwrt policy (%s): %w", mode, err)
	}
	obs, err := openwrt.ActivatePolicy(ctx, prep, func() error { return ctx.Err() })
	if err != nil {
		return fmt.Errorf("activate openwrt policy (%s): %w", mode, err)
	}
	bootID, err := openWrtBootID()
	if err != nil {
		return err
	}
	marks, err := compiler.OpenWrtDNSClassMarks(program)
	if err != nil {
		return err
	}
	var sink *domain.DNSClassSink
	var dnsGate *domain.OpenWrtDNSGate
	if program.DNS != nil && program.DNS.Gate != nil {
		sink = program.DNS.Gate.UpstreamSink
		dnsGate = program.DNS.Gate
	}
	now := time.Now().UTC().Truncate(time.Second)
	deadline := now.Add(30 * time.Second)
	expires := now.Add(24 * time.Hour)
	mgmt := hexDigest("takeover-mgmt-path")
	permit := domain.InitialBlockPermit{
		Platform:          domain.InitialBlockOpenWrtPolicy,
		TenantID:          labTenant,
		NodeID:            "dorm",
		NamespaceID:       labNS,
		LeaseID:           domainLeaseID,
		OperationID:       "op-" + mode + "-" + strconv.FormatInt(now.Unix(), 10),
		Epoch:             "epoch-1",
		ReleaseResourceID: "rel-takeover-domain",
		ReleaseWorkID:     "work-" + mode,
		InputGeneration:   1,
		PreviousRevision:  0,
		TargetRevision:    1,
		PlanHash:          hexDigest("plan-" + mode),
		ArtifactDigest:    hexDigest("artifact-" + mode),
		ExpiresAt:         expires.Format(time.RFC3339),
	}
	state := domainLabState{
		Mode:        mode,
		BootID:      bootID,
		Preparation: prep,
		Result:      obs,
		Permit:      permit,
		Management:  mgmt,
		Marks:       marks,
		Sink:        sink,
		Selectors:   program.Routing.Selectors,
		DNSGate:     dnsGate,
		SetNames:    setNames,
	}
	if err := writeJSONFile(statePath, state, 0o600); err != nil {
		return err
	}
	if mode == "claude-uu" {
		if err := writeOpenWrtJournalRecord(state, model, dnsResolver, now, deadline); err != nil {
			return fmt.Errorf("write fw4 journal: %w", err)
		}
	}
	out, _ := json.MarshalIndent(map[string]any{
		"mode":              mode,
		"bootId":            bootID,
		"definitionsDigest": obs.DefinitionsDigest,
		"forwardDigest":     obs.ForwardDigest,
		"classifierDigest":  obs.ClassifierDigest,
		"selectors":         len(program.Routing.Selectors),
		"marks":             marks,
		"sink":              sink,
		"setNames":          setNames,
		"routes":            len(program.Routing.Routes),
	}, "", "  ")
	fmt.Println(string(out))
	return nil
}

type labOpenWrtPolicyRecord struct {
	Version             string                             `json:"schemaVersion"`
	AuthorityID         string                             `json:"authorityId,omitempty"`
	AuthorityGeneration uint64                             `json:"authorityGeneration,omitempty"`
	Phase               string                             `json:"phase"`
	Permit              domain.InitialBlockPermit          `json:"permit"`
	Plan                compiler.OpenWrtPolicyCapabilities `json:"plan"`
	Management          string                             `json:"managementPathSha256"`
	BootID              string                             `json:"bootId"`
	PreparedAt          time.Time                          `json:"preparedAt"`
	Deadline            time.Time                          `json:"deadline"`
	Result              *agent.OpenWrtRoutedResult         `json:"result,omitempty"`
}

func writeOpenWrtJournalRecord(state domainLabState, model compiler.OpenWrtPolicyModel, resolver *domain.OpenWrtDNSResolverProfile, preparedAt, deadline time.Time) error {
	if err := os.MkdirAll(domainJournalDir, 0o700); err != nil {
		return err
	}
	caps := compiler.OpenWrtPolicyCapabilities{
		SchemaVersion: compiler.OpenWrtPolicyCapabilitiesSchema,
		Model:         model,
		Preparation:   state.Preparation,
		DNSResolver:   resolver,
	}
	result := &agent.OpenWrtRoutedResult{
		OperationID:      state.Permit.OperationID,
		PlanHash:         state.Permit.PlanHash,
		WorkID:           state.Permit.ReleaseWorkID,
		TargetRevision:   state.Permit.TargetRevision,
		Rules:            state.Result,
		RoutingDigest:    state.Preparation.RoutingDigest,
		ReplyDigest:      state.Preparation.RoutingDigest,
		ManagementDigest: state.Management,
	}
	rec := labOpenWrtPolicyRecord{
		Version:    "switchyard.openwrt-policy-journal.v2",
		Phase:      "verified",
		Permit:     state.Permit,
		Plan:       caps,
		Management: state.Management,
		BootID:     state.BootID,
		PreparedAt: preparedAt,
		Deadline:   deadline,
		Result:     result,
	}
	return writeCompactJSONFile(domainJournalFile, rec, 0o600)
}

func writeCompactJSONFile(path string, v any, mode os.FileMode) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeAtomicFile(path, raw, mode)
}

func writeJSONFile(path string, v any, mode os.FileMode) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomicFile(path, raw, mode)
}

func writeAtomicFile(path string, raw []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func loadDomainState(f map[string]string) (domainLabState, error) {
	var state domainLabState
	raw, err := os.ReadFile(defaultFlag(f, "state", domainDefaultState))
	if err != nil {
		return state, err
	}
	err = json.Unmarshal(raw, &state)
	return state, err
}

func openWrtDomainServe(f map[string]string) error {
	state, err := loadDomainState(f)
	if err != nil {
		return err
	}
	listen := netip.MustParseAddrPort(defaultFlag(f, "listen", domainGateListen))
	if state.DNSGate != nil {
		listen = state.DNSGate.Listen
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return agent.ServeOpenWrtDNSGate(ctx, listen)
}

func openWrtDomainSwitch(f map[string]string) error {
	state, err := loadDomainState(f)
	if err != nil {
		return err
	}
	if len(state.Selectors) == 0 {
		return errors.New("no selectors in state")
	}
	idx, err := strconv.Atoi(defaultFlag(f, "index", "0"))
	if err != nil {
		return err
	}
	selector := state.Selectors[0]
	candidate, ok := selector.CandidateOf(domain.SelectorPosition(idx))
	if !ok {
		return compiler.ErrInvalidPlan
	}
	nft, err := findNFT()
	if err != nil {
		return err
	}
	mapName := compiler.LinuxSelectorMapName(selector.ID)
	hasElem, err := selectorMapHasElements(nft, mapName)
	if err != nil {
		return err
	}
	var text []byte
	if !hasElem {
		text = fmt.Appendf(nil, "add element inet fw4 %s { %d : goto %s }\n",
			mapName, compiler.LinuxSelectorKey, compiler.LinuxSelectorChainName(selector.ID, candidate.Position))
	} else {
		text, err = compiler.LinuxSelectorSwitchText(selector, domain.SelectorPosition(idx))
		if err != nil {
			return err
		}
	}
	if _, err := runCmd(nft, string(text), "-f", "-"); err != nil {
		return err
	}
	fmt.Printf("SWITCH_OK index=%d egress=%s table=%d\n", idx,
		candidate.EgressID, candidate.Table)
	return nil
}

func selectorMapHasElements(nft, mapName string) (bool, error) {
	out, err := runCmd(nft, "", "-j", "list", "map", "inet", "fw4", mapName)
	if err != nil {
		return false, err
	}
	var doc struct {
		NFTables []struct {
			Map *struct {
				Name string            `json:"name"`
				Elem []json.RawMessage `json:"elem"`
			} `json:"map"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return false, fmt.Errorf("parse nft map %s: %w", mapName, err)
	}
	for _, item := range doc.NFTables {
		if item.Map != nil && item.Map.Name == mapName {
			return len(item.Map.Elem) > 0, nil
		}
	}
	return false, fmt.Errorf("nft map %s not found in output", mapName)
}

func openWrtDomainDrop(f map[string]string) error {
	state, err := loadDomainState(f)
	if err != nil {
		return err
	}
	if len(state.Selectors) == 0 {
		return errors.New("no selectors in state")
	}
	mapName := compiler.LinuxSelectorMapName(state.Selectors[0].ID)
	script := fmt.Sprintf("delete element inet fw4 %s { %d }\n", mapName, compiler.LinuxSelectorKey)
	nft, err := findNFT()
	if err != nil {
		return err
	}
	if _, err := runCmd(nft, script, "-f", "-"); err != nil {
		return err
	}
	fmt.Printf("DROP_OK map=%s\n", mapName)
	return nil
}

func openWrtDomainQuery(f map[string]string) error {
	server := defaultFlag(f, "server", domainGateListen)
	name := defaultFlag(f, "name", "claude.test.")
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	timeout, err := time.ParseDuration(defaultFlag(f, "timeout", "2500ms"))
	if err != nil {
		return err
	}
	useTCP := f["tcp"] == "true"
	q := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: uint16(time.Now().UnixNano() & 0xffff), RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	raw, err := q.Pack()
	if err != nil {
		return err
	}
	res := map[string]any{"server": server, "name": name, "tcp": useTCP}
	var replyBytes []byte
	if useTCP {
		d := net.Dialer{Timeout: timeout}
		conn, err := d.Dial("tcp4", server)
		if err != nil {
			res["error"] = err.Error()
		} else {
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(timeout))
			pkt := append([]byte{byte(len(raw) >> 8), byte(len(raw))}, raw...)
			if _, err := conn.Write(pkt); err != nil {
				res["error"] = err.Error()
			} else {
				var lenBuf [2]byte
				if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
					res["error"] = err.Error()
				} else {
					replyBytes = make([]byte, int(lenBuf[0])<<8|int(lenBuf[1]))
					if _, err := io.ReadFull(conn, replyBytes); err != nil {
						res["error"] = err.Error()
						replyBytes = nil
					}
				}
			}
		}
	} else {
		conn, err := net.DialTimeout("udp4", server, timeout)
		if err != nil {
			res["error"] = err.Error()
		} else {
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(timeout))
			if _, err := conn.Write(raw); err != nil {
				res["error"] = err.Error()
			} else {
				buf := make([]byte, 4096)
				n, err := conn.Read(buf)
				if err != nil {
					res["error"] = err.Error()
				} else {
					replyBytes = buf[:n]
				}
			}
		}
	}
	if len(replyBytes) > 0 {
		var reply dnsmessage.Message
		if err := reply.Unpack(replyBytes); err != nil {
			res["error"] = err.Error()
		} else {
			res["rcode"] = reply.RCode.String()
			res["truncated"] = reply.Truncated
			addrs := []string{}
			ttls := []uint32{}
			for _, ans := range reply.Answers {
				if a, ok := ans.Body.(*dnsmessage.AResource); ok {
					addrs = append(addrs, netip.AddrFrom4(a.A).String())
					ttls = append(ttls, ans.Header.TTL)
				}
			}
			res["answers"] = addrs
			res["ttls"] = ttls
		}
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(res)
}

func openWrtDomainSinkCheck(f map[string]string) error {
	state, err := loadDomainState(f)
	if err != nil {
		return err
	}
	if state.Sink == nil {
		return errors.New("no sink in state")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = openwrt.ObserveDNSClassSink(ctx, *state.Sink, state.Marks)
	res := map[string]any{"sink": state.Sink, "ok": err == nil}
	if err != nil {
		res["error"] = err.Error()
	}
	enc := json.NewEncoder(os.Stdout)
	_ = enc.Encode(res)
	if err != nil {
		return err
	}
	return nil
}

func openWrtDomainSinkRemove(f map[string]string) error {
	state, err := loadDomainState(f)
	if err != nil {
		return err
	}
	if state.Sink == nil {
		return errors.New("no sink in state")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return openwrt.RemoveDNSClassSink(ctx, *state.Sink, state.Marks)
}

func openWrtDomainRefreshBoot(f map[string]string) error {
	bootID, err := openWrtBootID()
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(domainJournalFile)
	if err != nil {
		return err
	}
	var doc labOpenWrtPolicyRecord
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	oldBoot := doc.BootID
	now := time.Now().UTC().Truncate(time.Second)
	doc.BootID = bootID
	doc.PreparedAt = now
	doc.Deadline = now.Add(30 * time.Second)
	doc.Permit.ExpiresAt = now.Add(24 * time.Hour).Format(time.RFC3339)
	if err := writeCompactJSONFile(domainJournalFile, doc, 0o600); err != nil {
		return err
	}
	fmt.Printf("BOOT_REFRESHED old=%v new=%s\n", oldBoot, bootID)
	return nil
}

func openWrtDomainRestore(f map[string]string) error {
	state, err := loadDomainState(f)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return openwrt.RestorePolicy(ctx, state.Preparation)
}

func openWrtDomainSetShow(f map[string]string) error {
	state, err := loadDomainState(f)
	if err != nil {
		return err
	}
	nft, err := findNFT()
	if err != nil {
		return err
	}
	for label, name := range state.SetNames {
		out, err := runCmd(nft, "", "list", "set", "inet", "fw4", name)
		fmt.Printf("=== %s (%s) err=%v ===\n%s\n", label, name, err, out)
	}
	return nil
}

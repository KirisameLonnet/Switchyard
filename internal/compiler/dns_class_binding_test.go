package compiler

import (
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func dnsClassFixture() (domain.OpenWrtDNSPolicy, domain.LinuxRoutedProgram) {
	version := domain.DNSGroupVersion{TenantID: "t", LibraryID: "l", GroupID: "claude", Revision: 1, Digest: "d"}
	policy := domain.OpenWrtDNSPolicy{Group: domain.DNSDomainGroup{Version: version},
		Routes: []domain.LinuxDNSBinding{{SubjectID: "s1", RuleID: "r1", Group: version}},
		Gate: &domain.OpenWrtDNSGate{ProtectedUpstream: netip.MustParseAddrPort("203.0.113.53:53"),
			UpstreamBindings: []domain.DNSClassUpstreamBinding{{Group: version, Mark: 0x40, Mask: 0xff}},
			UpstreamSink:     &domain.DNSClassSink{Device: "swysink", Table: 200, Priority: 90}}}
	group := domain.LinuxSelectorGroup{ID: "g1", Family: domain.PathIPv4, Candidates: []domain.LinuxSelectorCandidate{
		{Position: 0, EgressID: "a", Mark: 0x1, Mask: 0xff, Table: 101}, {Position: 1, EgressID: "b", Mark: 0x2, Mask: 0xff, Table: 102}}}
	program := domain.LinuxRoutedProgram{Selectors: []domain.LinuxSelectorGroup{group},
		Routes: []domain.LinuxRouteSelection{{SubjectID: "s1", RuleID: "r1", EgressID: "a", Mark: 0x1, Mask: 0xff, SelectorID: "g1"}}}
	return policy, program
}

func TestResolveDNSClassMarksDerivesClassEgress(t *testing.T) {
	policy, program := dnsClassFixture()
	marks, err := ResolveDNSClassMarks(policy, program, &domain.LinuxLocalPolicy{ProbeMark: 0x4000_0001})
	if err != nil || len(marks) != 1 || marks[0].SelectorID != "g1" || marks[0].Blocked || marks[0].Mark != 0x40 {
		t.Fatalf("%+v %v", marks, err)
	}
	// A class with one fixed egress rewrites to that egress's mark.
	program.Routes[0].SelectorID, program.Selectors = "", nil
	marks, err = ResolveDNSClassMarks(policy, program, nil)
	if err != nil || marks[0].SelectorID != "" || marks[0].EgressMark != 0x1 {
		t.Fatalf("%+v %v", marks, err)
	}
	// No route for the class: every candidate is unavailable, so it is blocked.
	program.Routes = nil
	if marks, err = ResolveDNSClassMarks(policy, program, nil); err != nil || !marks[0].Blocked {
		t.Fatalf("%+v %v", marks, err)
	}
}

func TestResolveDNSClassMarksRejectsInvalid(t *testing.T) {
	for name, edit := range map[string]func(*domain.OpenWrtDNSPolicy, *domain.LinuxRoutedProgram){
		"zero mark": func(p *domain.OpenWrtDNSPolicy, _ *domain.LinuxRoutedProgram) { p.Gate.UpstreamBindings[0].Mark = 0 },
		"mark outside": func(p *domain.OpenWrtDNSPolicy, _ *domain.LinuxRoutedProgram) {
			p.Gate.UpstreamBindings[0].Mark = 0x140
		},
		"mask differs": func(p *domain.OpenWrtDNSPolicy, _ *domain.LinuxRoutedProgram) {
			p.Gate.UpstreamBindings[0].Mask = 0xf0ff
		},
		"equals egress": func(p *domain.OpenWrtDNSPolicy, _ *domain.LinuxRoutedProgram) { p.Gate.UpstreamBindings[0].Mark = 0x2 },
		"unknown class": func(p *domain.OpenWrtDNSPolicy, _ *domain.LinuxRoutedProgram) {
			p.Gate.UpstreamBindings[0].Group.GroupID = "x"
		},
		"same mark twice": func(p *domain.OpenWrtDNSPolicy, _ *domain.LinuxRoutedProgram) {
			p.Gate.UpstreamBindings = append(p.Gate.UpstreamBindings, p.Gate.UpstreamBindings[0])
		},
		"probe mark": func(p *domain.OpenWrtDNSPolicy, _ *domain.LinuxRoutedProgram) { p.Gate.UpstreamBindings[0].Mark = 0x40 },
		"mixed selectors": func(_ *domain.OpenWrtDNSPolicy, g *domain.LinuxRoutedProgram) {
			second := g.Routes[0]
			second.SelectorID = "g2"
			g.Routes = append(g.Routes, second)
		},
		"unpublished selector": func(_ *domain.OpenWrtDNSPolicy, g *domain.LinuxRoutedProgram) { g.Selectors = nil },
	} {
		t.Run(name, func(t *testing.T) {
			policy, program := dnsClassFixture()
			edit(&policy, &program)
			probe := &domain.LinuxLocalPolicy{ProbeMark: 0x4000_0001}
			if name == "probe mark" {
				probe.ProbeMark = 0x40
			}
			if _, err := ResolveDNSClassMarks(policy, program, probe); err == nil {
				t.Fatal("invalid binding accepted")
			}
		})
	}
}

func TestDNSClassChainIsRouteTypeAndFailsClosed(t *testing.T) {
	policy, program := dnsClassFixture()
	marks, _ := ResolveDNSClassMarks(policy, program, nil)
	text, err := RenderOpenWrtDNSClassChain(marks, program.Selectors, "lease1")
	if err != nil {
		t.Fatal(err)
	}
	out := string(text)
	if !strings.Contains(out, "type route hook output") || !strings.Contains(out, "goto "+LinuxSelectorGroupName("g1")) {
		t.Fatalf("class DNS must jump into the class selector from a route-type hook: %s", out)
	}
	if _, err = RenderOpenWrtDNSClassChain(marks, nil, "lease1"); err == nil {
		t.Fatal("jump to a missing selector rendered")
	}
	blocked := []domain.DNSClassMarkRoute{{Group: marks[0].Group, Mark: 0x40, Mask: 0xff, Blocked: true}}
	if text, err = RenderOpenWrtDNSClassChain(blocked, nil, "lease1"); err != nil || !strings.Contains(string(text), "meta mark & 0xff == 0x40 counter drop") {
		t.Fatalf("%s %v", text, err)
	}
	rules := DNSClassSinkRPDB(*policy.Gate.UpstreamSink, marks)
	if len(rules) != 1 || rules[0].Action != domain.LinuxRPDBLookup || rules[0].Table != 200 || rules[0].Priority != 90 || rules[0].MarkValue != 0x40 {
		t.Fatalf("%+v", rules)
	}
}

func TestValidOpenWrtDNSGateBoundProtectedUpstream(t *testing.T) {
	policy, _ := dnsClassFixture()
	gate := *policy.Gate
	gate.Listen, gate.Upstream = netip.MustParseAddrPort("127.0.0.1:5353"), netip.MustParseAddrPort("127.0.0.1:5355")
	if !ValidOpenWrtDNSGate(&gate) {
		t.Fatal("bound routable protected upstream rejected")
	}
	gate.UpstreamBindings = nil
	if ValidOpenWrtDNSGate(&gate) {
		t.Fatal("unbound protected upstream must stay loopback")
	}
}

func TestDNSClassRejectsLocalClassCoveringUpstream(t *testing.T) {
	cover := func(prefix string, protocols []uint8, ports []domain.PortRange) *domain.LinuxLocalPolicy {
		return &domain.LinuxLocalPolicy{ProbeMark: 0x4000_0001, Classes: []domain.LinuxLocalPolicyClass{{ID: "wide", Family: domain.PathIPv4,
			Destinations: []netip.Prefix{netip.MustParsePrefix(prefix)}, Protocols: protocols, DestinationPorts: ports}}}
	}
	policy, program := dnsClassFixture()
	for name, local := range map[string]*domain.LinuxLocalPolicy{
		"exact host":   cover("203.0.113.53/32", nil, nil),
		"covering net": cover("203.0.113.0/24", []uint8{17}, nil),
		"port range":   cover("203.0.113.0/24", []uint8{17}, []domain.PortRange{{First: 50, Last: 60}}),
	} {
		if _, err := ResolveDNSClassMarks(policy, program, local); err == nil || !strings.Contains(err.Error(), "wide") {
			t.Fatalf("%s: overlap not reported: %v", name, err)
		}
	}
	for name, local := range map[string]*domain.LinuxLocalPolicy{
		"other destination": cover("198.51.100.0/24", nil, nil),
		"other protocol":    cover("203.0.113.0/24", []uint8{1}, nil),
		"other port":        cover("203.0.113.0/24", []uint8{17}, []domain.PortRange{{First: 443, Last: 443}}),
	} {
		if _, err := ResolveDNSClassMarks(policy, program, local); err != nil {
			t.Fatalf("%s: false conflict: %v", name, err)
		}
	}
}

func TestDNSClassSinkValidation(t *testing.T) {
	for name, edit := range map[string]func(*domain.OpenWrtDNSGate){
		"no sink":           func(g *domain.OpenWrtDNSGate) { g.UpstreamSink = nil },
		"zero table":        func(g *domain.OpenWrtDNSGate) { g.UpstreamSink.Table = 0 },
		"main table":        func(g *domain.OpenWrtDNSGate) { g.UpstreamSink.Table = 254 },
		"egress table":      func(g *domain.OpenWrtDNSGate) { g.UpstreamSink.Table = 101 },
		"egress device":     func(g *domain.OpenWrtDNSGate) { g.UpstreamSink.Device = "tun0" },
		"reserved priority": func(g *domain.OpenWrtDNSGate) { g.UpstreamSink.Priority = 32766 },
	} {
		policy, program := dnsClassFixture()
		program.Selectors[0].Candidates[0].Table, program.Selectors[0].Candidates[0].Interface = 101, "tun0"
		edit(policy.Gate)
		if _, err := ResolveDNSClassMarks(policy, program, nil); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

// End to end from a compiled OpenWrt policy: the binding resolves against the
// policy's own DNS-ordered selector, and the rendered fragment carries one
// route-type class chain that jumps into the same selector group as the class
// traffic chain.
func TestOpenWrtPolicyRendersDNSClassBinding(t *testing.T) {
	program, dns, version := selectorDNSFixture(t)
	selector := program.Routing.Selectors[0]
	gate := &domain.OpenWrtDNSGate{Listen: netip.MustParseAddrPort("127.0.0.1:5353"), Upstream: netip.MustParseAddrPort("127.0.0.1:5355"),
		ProtectedUpstream: netip.MustParseAddrPort("203.0.113.53:53"),
		UpstreamBindings:  []domain.DNSClassUpstreamBinding{{Group: version, Mark: 0x7f000000, Mask: 0xff000000}},
		UpstreamSink:      &domain.DNSClassSink{Device: "swysink", Table: 300, Priority: 50}}
	dns.Gate = gate
	program.DNS = &dns
	fragment, err := RenderOpenWrtPolicy(program)
	if err != nil {
		t.Fatal(err)
	}
	text := string(fragment)
	want := "meta mark & 0xff000000 == 0x7f000000 counter goto " + LinuxSelectorGroupName(selector.ID)
	if strings.Count(text, "chain swy_roles_dnsclass {") != 1 || !strings.Contains(text, "type route hook output") || !strings.Contains(text, want) {
		t.Fatalf("class DNS chain missing or not bound to the class selector (%s):\n%s", want, text)
	}
	// A mark equal to an egress mark is refused at validation.
	gate.UpstreamBindings[0].Mark = 0x01000000
	if _, err = RenderOpenWrtPolicy(program); err == nil {
		t.Fatal("a mark equal to an egress mark was accepted")
	}
	// Without a binding nothing changes.
	gate.UpstreamBindings, gate.UpstreamSink = nil, nil
	gate.ProtectedUpstream = netip.MustParseAddrPort("127.0.0.1:5356")
	if fragment, err = RenderOpenWrtPolicy(program); err != nil || strings.Contains(string(fragment), "dnsclass") {
		t.Fatalf("unbound policy must not render the class chain: %v", err)
	}
}

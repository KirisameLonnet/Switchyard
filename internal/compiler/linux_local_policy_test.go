package compiler

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func localPolicyEgresses() []LinuxLocalEgress {
	return []LinuxLocalEgress{
		{ID: "tun-a", LeaseID: "routed-a", Interface: "tunA", Gateway: netip.MustParseAddr("198.51.100.1"),
			Mark: 0x11, Mask: 0xff, Table: 101, LookupPriority: 100, TerminalPriority: 110},
		{ID: "tun-b", LeaseID: "routed-b", Interface: "tunB", Gateway: netip.MustParseAddr("203.0.113.1"),
			Mark: 0x12, Mask: 0xff, Table: 102, LookupPriority: 100, TerminalPriority: 110},
	}
}

func localPolicyFixture() domain.LinuxLocalPolicy {
	uid := uint32(998)
	return domain.LinuxLocalPolicy{ProbeMark: 0x5eed,
		UnderlayPrefixes: []netip.Prefix{netip.MustParsePrefix("82.139.215.229/32")},
		Classes: []domain.LinuxLocalPolicyClass{{
			ID: "resolver-upstream", Family: domain.PathIPv4,
			Destinations: []netip.Prefix{netip.MustParsePrefix("9.9.9.9/32")},
			Protocols:    []uint8{17}, DestinationPorts: []domain.PortRange{{First: 53, Last: 53}},
			Egresses: []string{"tun-a", "tun-b"},
		}, {
			ID: "ntp", Family: domain.PathIPv4,
			Destinations: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
			Protocols:    []uint8{17}, DestinationPorts: []domain.PortRange{{First: 123, Last: 123}},
			SocketOwnerUID: &uid, Egresses: []string{"tun-b", "tun-a"},
		}}}
}

func TestResolveLinuxLocalPolicyReusesForwardedSelectorIdentity(t *testing.T) {
	policy, err := ResolveLinuxLocalPolicy(localPolicyFixture(), localPolicyEgresses())
	if err != nil {
		t.Fatal(err)
	}
	if len(policy.Routes) != 2 || len(policy.Selectors) != 2 {
		t.Fatalf("expected one route and one group per class: %+v", policy)
	}
	// The local group identity must equal the forwarded derivation, so one
	// switch moves both directions.
	want := hostSelectorID([]string{"tun-a", "tun-b"}, 32)
	if policy.Selectors[0].ID != want && policy.Selectors[1].ID != want {
		t.Fatalf("local selector did not reuse the forwarded group identity: %+v", policy.Selectors)
	}
	for _, route := range policy.Routes {
		group, ok := LinuxSelectorGroupOf(domain.LinuxRoutedProgram{Selectors: policy.Selectors}, route.SelectorID)
		if !ok {
			t.Fatalf("route %s references an unpublished group", route.ClassID)
		}
		candidate, _ := group.CandidateOf(group.Initial)
		if candidate.EgressID != route.EgressID || candidate.Mark != route.Mark {
			t.Fatalf("route %s does not start at its group's initial candidate", route.ClassID)
		}
	}
}

func TestRenderLinuxLocalRouteNFTExcludesProbeAndUnderlay(t *testing.T) {
	policy, err := ResolveLinuxLocalPolicy(localPolicyFixture(), localPolicyEgresses())
	if err != nil {
		t.Fatal(err)
	}
	chain := domain.LinuxRouteChain{Table: "swy", Chain: "out", LeaseID: "local-out", BaseDigest: strings.Repeat("a", 64)}
	raw, err := RenderLinuxLocalRouteNFT(policy, chain)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Nftables []struct {
			Add *struct {
				Rule struct {
					Expr []map[string]any `json:"expr"`
				} `json:"rule"`
			} `json:"add"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Nftables) < 5 {
		t.Fatalf("expected flush, exclusions and class rules: %s", raw)
	}
	body := string(raw)
	if !strings.Contains(body, "mark") || !strings.Contains(body, "return") {
		t.Fatal("probe mark exclusion is missing")
	}
	if !strings.Contains(body, "82.139.215.229") {
		t.Fatal("underlay prefix exclusion is missing")
	}
	if !strings.Contains(body, "skuid") || !strings.Contains(body, "998") {
		t.Fatal("socket owner condition is missing")
	}
	if !strings.Contains(body, "53") || !strings.Contains(body, "123") {
		t.Fatal("destination port conditions are missing")
	}
	if strings.Contains(body, "iifname") {
		t.Fatal("a local rule must not match a forwarded ingress interface")
	}
}

func TestResolveLinuxLocalPolicyRejectsUnboundedDeclarations(t *testing.T) {
	for name, mutate := range map[string]func(*domain.LinuxLocalPolicy){
		"no-probe-mark":  func(p *domain.LinuxLocalPolicy) { p.ProbeMark = 0 },
		"hostname-class": func(p *domain.LinuxLocalPolicy) { p.Classes[0].Destinations = nil },
		"portless-range": func(p *domain.LinuxLocalPolicy) {
			p.Classes[0].DestinationPorts = []domain.PortRange{{First: 53, Last: 52}}
		},
		"bad-port-proto":  func(p *domain.LinuxLocalPolicy) { p.Classes[0].Protocols = []uint8{1} },
		"empty-egresses":  func(p *domain.LinuxLocalPolicy) { p.Classes[0].Egresses = nil },
		"duplicate-class": func(p *domain.LinuxLocalPolicy) { p.Classes[1].ID = p.Classes[0].ID },
	} {
		t.Run(name, func(t *testing.T) {
			fixture := localPolicyFixture()
			mutate(&fixture)
			if _, err := ResolveLinuxLocalPolicy(fixture, localPolicyEgresses()); err == nil {
				t.Fatal("invalid local policy declaration was accepted")
			}
		})
	}
}

func TestResolveLinuxLocalPolicySkipsFullyUnavailableClass(t *testing.T) {
	fixture := localPolicyFixture()
	egresses := localPolicyEgresses()
	for i := range egresses {
		egresses[i].State = hostEgressUnavailable
	}
	policy, err := ResolveLinuxLocalPolicy(fixture, egresses)
	if err != nil {
		t.Fatal(err)
	}
	if len(policy.Routes) != 0 || len(policy.Selectors) != 0 {
		t.Fatalf("a fully unavailable class must not publish a route: %+v", policy)
	}
}

func TestRenderLinuxLocalRouteNFTIsDeterministic(t *testing.T) {
	policy, err := ResolveLinuxLocalPolicy(localPolicyFixture(), localPolicyEgresses())
	if err != nil {
		t.Fatal(err)
	}
	chain := domain.LinuxRouteChain{Table: "swy", Chain: "out", LeaseID: "local-out", BaseDigest: strings.Repeat("a", 64)}
	first, err := RenderLinuxLocalRouteNFT(policy, chain)
	if err != nil {
		t.Fatal(err)
	}
	second, err := RenderLinuxLocalRouteNFT(policy, chain)
	if err != nil || string(first) != string(second) {
		t.Fatal("local route rendering is not deterministic")
	}
}

func TestRenderOpenWrtLocalPolicyTextUsesSharedSelectors(t *testing.T) {
	policy, err := ResolveLinuxLocalPolicy(localPolicyFixture(), localPolicyEgresses())
	if err != nil {
		t.Fatal(err)
	}
	text, err := RenderOpenWrtLocalPolicy(policy, "local-lease")
	if err != nil {
		t.Fatal(err)
	}
	body := string(text)
	for _, want := range []string{
		"chain swy_g_" + policy.Selectors[0].ID,
		"map swy_sel_" + policy.Selectors[0].ID,
		"chain swy_local-lease_local {",
		"type route hook output priority -150; policy accept;",
		"meta mark 0x5eed",
		"82.139.215.229",
		"meta skuid 998",
		"goto swy_g_",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("fw4 local fragment is missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "iifname") {
		t.Fatal("fw4 local fragment must not match a forwarded ingress interface")
	}
	// The selector definition must be the same one the forwarded fragment uses.
	group := policy.Selectors[0]
	forwarded, err := LinuxSelectorText(group, "fw4")
	if err != nil || !strings.Contains(body, string(forwarded)) {
		t.Fatal("local fragment did not embed the shared selector group definition")
	}
	if _, err := RenderOpenWrtLocalPolicy(policy, ""); err == nil {
		t.Fatal("empty lease identifier was accepted")
	}
}

func TestLocalPolicyMustMatchRoutingSelectors(t *testing.T) {
	routing := domain.LinuxRoutedProgram{Selectors: []domain.LinuxSelectorGroup{{
		ID: "0123456789abcdef", Family: domain.PathIPv4, Initial: 0,
		Candidates: []domain.LinuxSelectorCandidate{
			{Position: 0, EgressID: "tun-a", LeaseID: "routed-a", Interface: "tunA", Gateway: netip.MustParseAddr("198.51.100.1"), Mark: 0x11, Mask: 0xff, Table: 101},
			{Position: 1, EgressID: "tun-b", LeaseID: "routed-b", Interface: "tunB", Gateway: netip.MustParseAddr("203.0.113.1"), Mark: 0x12, Mask: 0xff, Table: 102},
		}}}}
	local := &domain.LinuxLocalPolicy{ProbeMark: 1, Classes: []domain.LinuxLocalPolicyClass{{ID: "c", Family: domain.PathIPv4,
		Destinations: []netip.Prefix{netip.MustParsePrefix("9.9.9.9/32")}, Egresses: []string{"tun-a", "tun-b"}}},
		Routes:    []domain.LinuxLocalRoute{{ClassID: "c", SelectorID: "0123456789abcdef", Destination: netip.MustParseAddr("9.9.9.9")}},
		Selectors: routing.Selectors}
	if !LocalPolicyMatchesRouting(local, routing) {
		t.Fatal("a local policy reusing the routed group was rejected")
	}
	foreign := *local
	foreign.Selectors = []domain.LinuxSelectorGroup{{ID: "ffffffffffffffff"}}
	if LocalPolicyMatchesRouting(&foreign, routing) {
		t.Fatal("a local policy with a foreign selector group was accepted")
	}
	// A second selector set with the same candidates but a different ID would
	// let the two directions disagree, so it must be refused.
	second := routing.Selectors[0]
	second.ID = "fedcba9876543210"
	extra := *local
	extra.Selectors = append(append([]domain.LinuxSelectorGroup{}, local.Selectors...), second)
	if LocalPolicyMatchesRouting(&extra, routing) {
		t.Fatal("a second, unpublished selector set was accepted")
	}
}

func TestRenderOpenWrtPolicyEmbedsLocalChainOnce(t *testing.T) {
	group := domain.LinuxSelectorGroup{ID: "0123456789abcdef", Family: domain.PathIPv4, Initial: 0,
		Candidates: []domain.LinuxSelectorCandidate{
			{Position: 0, EgressID: "direct", LeaseID: "direct", Interface: "wan", Gateway: netip.MustParseAddr("198.51.100.1"), Mark: 0x01000000, Mask: 0xff000000, Table: 4001},
			{Position: 1, EgressID: "proxy", LeaseID: "proxy", Interface: "tun0", Gateway: netip.MustParseAddr("172.19.0.2"), Mark: 0x02000000, Mask: 0xff000000, Table: 4002},
		}}
	local := &domain.LinuxLocalPolicy{ProbeMark: 0x5eed, Routes: []domain.LinuxLocalRoute{{ClassID: "resolver",
		SelectorID: group.ID, Destination: netip.MustParseAddr("9.9.9.9"), EgressID: "direct"}}, Selectors: []domain.LinuxSelectorGroup{group}}
	chain, err := RenderOpenWrtLocalPolicyChain(*local, "lease")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(chain), "map swy_sel_") {
		t.Fatal("local chain redefined the selector map")
	}
	if !strings.Contains(string(chain), "goto swy_g_"+group.ID) {
		t.Fatal("local chain does not jump to the shared group")
	}
}

func wgReturnFixture() domain.LinuxLocalPolicy {
	return domain.LinuxLocalPolicy{ProbeMark: 0x5eed, Classes: []domain.LinuxLocalPolicyClass{{
		ID: "wg-return", Family: domain.PathIPv4, Protocols: []uint8{17},
		SourcePorts: []domain.PortRange{{First: 26666, Last: 26666}, {First: 51280, Last: 51280}},
		ExcludeDestinations: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")},
		Egresses: []string{"tun-a"},
	}}}
}

func TestResolveFixedLocalClassBySourcePort(t *testing.T) {
	policy, err := ResolveLinuxLocalPolicy(wgReturnFixture(), localPolicyEgresses())
	if err != nil {
		t.Fatal(err)
	}
	if len(policy.Routes) != 1 || len(policy.Selectors) != 0 {
		t.Fatalf("a fixed class publishes one route and no selector group: %+v", policy)
	}
	route := policy.Routes[0]
	if route.SelectorID != "" || route.Mark != 0x11 || route.Mask != 0xff || route.Table != 101 || route.Destination.IsValid() {
		t.Fatalf("fixed route is wrong: %+v", route)
	}
	chain := domain.LinuxRouteChain{Table: "swy", Chain: "out", LeaseID: "local-out", BaseDigest: strings.Repeat("a", 64)}
	raw, err := RenderLinuxLocalRouteNFT(policy, chain)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"sport"`, `26666`, `51280`, `"nfproto"`, `"mangle"`, `"!="`, `"len":12`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("nft JSON is missing %s:\n%s", want, raw)
		}
	}
}

func TestRenderOpenWrtFixedLocalClassText(t *testing.T) {
	policy, err := ResolveLinuxLocalPolicy(wgReturnFixture(), localPolicyEgresses())
	if err != nil {
		t.Fatal(err)
	}
	text, err := RenderOpenWrtLocalPolicy(policy, "local-lease")
	if err != nil {
		t.Fatal(err)
	}
	want := "meta nfproto ipv4 ip daddr != { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } meta l4proto udp udp sport { 26666, 51280 } meta mark set meta mark & 0xffffff00 | 0x11 counter return"
	if !strings.Contains(string(text), want) {
		t.Fatalf("fw4 fragment is missing %q:\n%s", want, text)
	}
}

func TestFixedLocalClassCombinesWithOwnerAndDestinationPort(t *testing.T) {
	uid := uint32(998)
	policy := domain.LinuxLocalPolicy{ProbeMark: 0x5eed, Classes: []domain.LinuxLocalPolicyClass{{
		ID: "combo", Family: domain.PathIPv4, Destinations: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		Protocols: []uint8{17}, DestinationPorts: []domain.PortRange{{First: 123, Last: 123}},
		SourcePorts: []domain.PortRange{{First: 40000, Last: 40010}}, SocketOwnerUID: &uid, Egresses: []string{"tun-b"},
		ExcludeDestinations: []netip.Prefix{netip.MustParsePrefix("203.0.113.128/25")},
	}}}
	resolved, err := ResolveLinuxLocalPolicy(policy, localPolicyEgresses())
	if err != nil {
		t.Fatal(err)
	}
	text, err := RenderOpenWrtLocalPolicy(resolved, "local-lease")
	if err != nil {
		t.Fatal(err)
	}
	want := "ip daddr 203.0.113.0-203.0.113.255 meta skuid 998 ip daddr != { 203.0.113.128/25 } meta l4proto udp udp sport { 40000-40010 } udp dport 123 meta mark set"
	if !strings.Contains(string(text), want) {
		t.Fatalf("combined selector is wrong:\n%s", text)
	}
}

func TestResolveLocalClassRejectsInvalidSourcePorts(t *testing.T) {
	for name, mutate := range map[string]func(*domain.LinuxLocalPolicy){
		"no-protocol":   func(p *domain.LinuxLocalPolicy) { p.Classes[0].Protocols = nil },
		"icmp":          func(p *domain.LinuxLocalPolicy) { p.Classes[0].Protocols = []uint8{1} },
		"two-protocols": func(p *domain.LinuxLocalPolicy) { p.Classes[0].Protocols = []uint8{6, 17} },
		"zero":          func(p *domain.LinuxLocalPolicy) { p.Classes[0].SourcePorts[0].First = 0 },
		"reversed": func(p *domain.LinuxLocalPolicy) {
			p.Classes[0].SourcePorts = []domain.PortRange{{First: 10, Last: 9}}
		},
		"exclude-unmasked": func(p *domain.LinuxLocalPolicy) {
			p.Classes[0].ExcludeDestinations = []netip.Prefix{netip.MustParsePrefix("10.0.0.1/8")}
		},
		"exclude-wrong-family": func(p *domain.LinuxLocalPolicy) {
			p.Classes[0].ExcludeDestinations = []netip.Prefix{netip.MustParsePrefix("fc00::/7")}
		},
		"exclude-invalid": func(p *domain.LinuxLocalPolicy) { p.Classes[0].ExcludeDestinations = []netip.Prefix{{}} },
		"too-many-excludes": func(p *domain.LinuxLocalPolicy) {
			for i := 0; i < 70; i++ {
				p.Classes[0].ExcludeDestinations = append(p.Classes[0].ExcludeDestinations,
					netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, byte(i), 0}), 24))
			}
		},
		"no-destination-no-port": func(p *domain.LinuxLocalPolicy) { p.Classes[0].SourcePorts = nil },
		"too-many": func(p *domain.LinuxLocalPolicy) {
			p.Classes[0].SourcePorts = nil
			for i := 1; i <= 40; i++ {
				p.Classes[0].SourcePorts = append(p.Classes[0].SourcePorts, domain.PortRange{First: uint16(i), Last: uint16(i)})
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := wgReturnFixture()
			mutate(&fixture)
			if _, err := ResolveLinuxLocalPolicy(fixture, localPolicyEgresses()); err == nil {
				t.Fatal("invalid declaration was accepted")
			}
		})
	}
}

func TestFixedLocalClassWithUnavailableEgressStaysUncovered(t *testing.T) {
	egresses := localPolicyEgresses()
	egresses[0].State = hostEgressUnavailable
	policy, err := ResolveLinuxLocalPolicy(wgReturnFixture(), egresses)
	if err != nil || len(policy.Routes) != 0 {
		t.Fatalf("an unavailable fixed egress must publish no route: %+v %v", policy, err)
	}
}

func TestFixedLocalRouteMustMatchPublishedEgress(t *testing.T) {
	policy, err := ResolveLinuxLocalPolicy(wgReturnFixture(), localPolicyEgresses())
	if err != nil {
		t.Fatal(err)
	}
	routing := domain.LinuxRoutedProgram{Selectors: []domain.LinuxSelectorGroup{{
		ID: "0123456789abcdef", Family: domain.PathIPv4,
		Candidates: []domain.LinuxSelectorCandidate{
			{Position: 0, EgressID: "tun-a", LeaseID: "routed-a", Interface: "tunA", Mark: 0x11, Mask: 0xff, Table: 101},
			{Position: 1, EgressID: "tun-b", LeaseID: "routed-b", Interface: "tunB", Mark: 0x12, Mask: 0xff, Table: 102}}}}}
	if !LocalPolicyMatchesRouting(&policy, routing) {
		t.Fatal("a fixed route on a published egress must match the routing program")
	}
	routing.Selectors[0].Candidates[0].Table = 999
	if LocalPolicyMatchesRouting(&policy, routing) {
		t.Fatal("a fixed route with a different table must not match")
	}
}

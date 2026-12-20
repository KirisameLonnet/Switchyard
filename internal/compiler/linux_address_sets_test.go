package compiler

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

// largePrefixList returns count distinct, non-adjacent /24 prefixes inside
// ordinary global unicast space. The gaps keep canonicalization from merging
// the list, so the fixture exercises a genuinely large member set.
func largePrefixList(count int) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, count)
	for i := range count {
		bytes := [4]byte{11, byte(i / 128), byte((i % 128) * 2)}
		prefixes = append(prefixes, netip.PrefixFrom(netip.AddrFrom4(bytes), 24))
	}
	return prefixes
}

func largeAddressPolicy(prefixes []netip.Prefix, egress string) domain.Policy {
	block := domain.Action{Kind: domain.ActionBlock}
	return domain.Policy{Default: &block, Rules: []domain.Rule{
		{ID: "large", Order: 1, Match: domain.Match{Destinations: prefixes},
			Action: domain.Action{Kind: domain.ActionRoute, Egress: egress}},
	}}
}

func largeLinuxModel(scope domain.LinuxBlockScope) LinuxDevicePolicyModel {
	return LinuxDevicePolicyModel{Scope: devicePolicyTestNode, NFTVersion: "1.1.7", Destinations: scope,
		Prerouting: domain.LinuxRouteChain{Table: "owned", Chain: "classify", LeaseID: "classify", BaseDigest: strings.Repeat("a", 64)},
		Forwarding: domain.LinuxRouteChain{Table: "owned", Chain: "guard", LeaseID: "guard", BaseDigest: strings.Repeat("b", 64)},
		Egresses: []LinuxDevicePolicyEgress{{ID: "direct", LeaseID: "direct", Interface: "eth1", Family: domain.PathIPv4,
			Gateway: netip.MustParseAddr("198.51.100.1"),
			Slot:    domain.LinuxMeshSlot{Mark: 1, Mask: 255, Table: 10001, LookupPriority: 80, TerminalPriority: 81}, MaxPacketBytes: 1380}},
		Sources: []domain.LinuxForwardBlock{{SubjectID: "observed-lan", Interface: "eth2", Source: netip.MustParsePrefix("10.64.10.11/32")}},
	}
}

func largeDevicePolicyDeployment(t *testing.T, destinations []netip.Prefix) DevicePolicyDeployment {
	t.Helper()
	body := `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[` +
		`{"id":"large","order":1,"match":{"destinations":` + prefixJSON(destinations) + `},"action":{"kind":"route","egress":"direct"}}]}`
	first := devicePolicyFixture(t, domain.InventoryLinuxNetlink, "lan", "eth2", "same-device", "large", body)
	first.Version.Intent.Management.InternetDestinations = []netip.Prefix{netip.MustParsePrefix("11.0.0.0/8")}
	first.Version.Intent.Management.InternalDestinations = []netip.Prefix{}
	first.Version.Intent.Management.ManagementDestinations = []netip.Prefix{}
	digest, err := first.Version.Intent.Digest()
	if err != nil {
		t.Fatal(err)
	}
	first.Version.Digest = digest
	deployment, err := ComposeDevicePolicyDeployment(devicePolicyTestNode, []DevicePolicyBinding{first}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return deployment
}

func prefixJSON(prefixes []netip.Prefix) string {
	values := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		values = append(values, `"`+prefix.String()+`"`)
	}
	return "[" + strings.Join(values, ",") + "]"
}

func TestLinuxLargePrefixListCompilesToSingleSetRule(t *testing.T) {
	for _, count := range []int{10000, 16384} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			prefixes := largePrefixList(count)
			deployment := largeDevicePolicyDeployment(t, prefixes)
			program, err := CompileLinuxDevicePolicyProgram(deployment, largeLinuxModel(*deployment.Manifest().Destinations))
			if err != nil {
				t.Fatal(err)
			}
			if len(program.Routes) != 1 || program.Routes[0].DestinationSet == "" {
				t.Fatalf("expected one set-backed selection, got %d", len(program.Routes))
			}
			set, found := program.AddressSet(program.Routes[0].DestinationSet)
			if !found || len(set.Prefixes) != len(prefixes) {
				t.Fatalf("set members %d, expected %d", len(set.Prefixes), len(prefixes))
			}
			forward, _, err := RenderLinuxHostRouteNFT(program)
			if err != nil {
				t.Fatal(err)
			}
			// Rule count must be constant: scope guards plus one rule.
			var batch struct {
				Nftables []json.RawMessage `json:"nftables"`
			}
			if json.Unmarshal(forward, &batch) != nil {
				t.Fatal("unmarshalable forward batch")
			}
			if len(batch.Nftables) > 4 {
				t.Fatalf("forward batch grew to %d entries for %d prefixes", len(batch.Nftables), count)
			}
			if !strings.Contains(string(forward), `@`+program.Routes[0].DestinationSet) {
				t.Fatal("the classification rule does not reference the set")
			}
		})
	}
}

func TestLinuxPrefixBudgetDiagnostic(t *testing.T) {
	deployment := largeDevicePolicyDeployment(t, largePrefixList(2000))
	model := largeLinuxModel(*deployment.Manifest().Destinations)
	model.AddressSetPrefixBudget = 1024
	_, err := CompileLinuxDevicePolicyProgram(deployment, model)
	diagnostic, ok := err.(CompileDiagnostic)
	if !ok || diagnostic.Code != "unsupported-capability" || !strings.Contains(diagnostic.Details, "budget") {
		t.Fatalf("expected an explicit budget diagnostic, got %v", err)
	}
}

func TestCanonicalAddressSetMergesAdjacentAndOverlaps(t *testing.T) {
	canonical, err := canonicalAddressSetPrefixes([]netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/25"),
		netip.MustParsePrefix("10.0.0.128/25"),
		netip.MustParsePrefix("10.0.1.0/24"),
		netip.MustParsePrefix("10.0.0.0/24"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(canonical) != 1 || canonical[0].String() != "10.0.0.0/23" {
		t.Fatalf("adjacent prefixes were not merged: %v", canonical)
	}
	if _, err := canonicalAddressSetPrefixes([]netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("2001:db8::/32"),
	}); err == nil {
		t.Fatal("a mixed-family set was accepted")
	}
}

// orderedPolicyProgram builds the owned chains a compiled ordered policy needs
// so its native render can be validated.
func orderedPolicyProgram(scope domain.LinuxBlockScope, source domain.LinuxForwardBlock) domain.LinuxRoutedProgram {
	return domain.LinuxRoutedProgram{NodeID: "node", NamespaceID: "root", NFTVersion: "1.1.7", GuardNextHop: true,
		ManagedSources: []domain.LinuxForwardBlock{source},
		Prerouting:     domain.LinuxRouteChain{Table: "owned", Chain: "classify", LeaseID: "classify", BaseDigest: strings.Repeat("a", 64)},
		Forwarding:     domain.LinuxRouteChain{Table: "owned", Chain: "guard", LeaseID: "guard", BaseDigest: strings.Repeat("b", 64)},
		DevicePolicy:   &domain.LinuxRoutedDevicePolicy{Scope: scope}}
}

func orderedExits() map[linuxDeviceEgressKey]LinuxDevicePolicyEgress {
	return map[linuxDeviceEgressKey]LinuxDevicePolicyEgress{
		{"direct", domain.PathIPv4}: {ID: "direct", LeaseID: "direct", Interface: "eth1", Family: domain.PathIPv4,
			Gateway: netip.MustParseAddr("198.51.100.1"),
			Slot:    domain.LinuxMeshSlot{Mark: 1, Mask: 255, Table: 10001, LookupPriority: 80, TerminalPriority: 81}, MaxPacketBytes: 1380},
		{"proxy", domain.PathIPv4}: {ID: "proxy", LeaseID: "proxy", Interface: "tun0", Family: domain.PathIPv4,
			Gateway: netip.MustParseAddr("172.19.0.2"),
			Slot:    domain.LinuxMeshSlot{Mark: 2, Mask: 255, Table: 10002, LookupPriority: 82, TerminalPriority: 83}, MaxPacketBytes: 1380},
	}
}

func orderedScope() domain.LinuxBlockScope {
	return domain.LinuxBlockScope{SchemaVersion: domain.LinuxBlockScopeVersion,
		InternetDestinations: []netip.Prefix{netip.MustParsePrefix("11.0.0.0/8")},
		InternalDestinations: []netip.Prefix{}, ManagementDestinations: []netip.Prefix{}}
}

// TestOrderedDefaultRouteWithLargeList proves the live pattern: one large
// direct list plus a default route through the proxy. The default is the last
// ordered class, not a blocked default.
func TestOrderedDefaultRouteWithLargeList(t *testing.T) {
	prefixes := largePrefixList(16384)
	direct := domain.Action{Kind: domain.ActionRoute, Egress: "direct"}
	policy := domain.Policy{Default: &direct, Rules: []domain.Rule{
		{ID: "chnroutes", Order: 1, Match: domain.Match{Destinations: prefixes}, Action: direct},
	}}
	source := domain.LinuxForwardBlock{SubjectID: "observed-lan", Interface: "eth2", Source: netip.MustParsePrefix("10.64.10.11/32")}
	program := orderedPolicyProgram(orderedScope(), source)
	if err := appendLinuxOrderedRoutes(&program, source, policy, &program.DevicePolicy.Scope, orderedExits(), false, false, MaxRoutedAddressSetPrefixes); err != nil {
		t.Fatal(err)
	}
	if !program.Ordered || len(program.Routes) != 2 || len(program.AddressSets) != 1 {
		t.Fatalf("expected two ordered classes and one set, got %d/%d ordered=%v",
			len(program.Routes), len(program.AddressSets), program.Ordered)
	}
	if program.Routes[0].DestinationSet == "" || program.Routes[1].DestinationSet != "" {
		t.Fatal("the large list was not lowered to a set ahead of the default route")
	}
	if program.Routes[1].RuleID != "default" || program.Routes[1].Egress != "eth1" {
		t.Fatalf("the default action was not the last ordered class: %#v", program.Routes[1])
	}
	forward, _, err := RenderLinuxHostRouteNFT(program)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(forward), `@`+program.Routes[0].DestinationSet) {
		t.Fatal("the large class does not reference its set")
	}
}

// TestOrderedPortRuleOrder proves first-match order between a port rule and a
// large-list rule: whichever comes first in the policy is emitted first.
func TestOrderedPortRuleOrder(t *testing.T) {
	prefixes := largePrefixList(16384)
	direct := domain.Action{Kind: domain.ActionRoute, Egress: "direct"}
	proxy := domain.Action{Kind: domain.ActionRoute, Egress: "proxy"}
	source := domain.LinuxForwardBlock{SubjectID: "observed-lan", Interface: "eth2", Source: netip.MustParsePrefix("10.64.10.11/32")}
	for _, tc := range []struct {
		name  string
		rules []domain.Rule
		first string
	}{
		{"port rule first", []domain.Rule{
			{ID: "stun", Order: 1, Match: domain.Match{Protocols: []uint8{17}, DestinationPorts: []domain.PortRange{{First: 3478, Last: 3478}}}, Action: direct},
			{ID: "chnroutes", Order: 2, Match: domain.Match{Destinations: prefixes}, Action: proxy},
		}, "stun"},
		{"large list first", []domain.Rule{
			{ID: "chnroutes", Order: 1, Match: domain.Match{Destinations: prefixes}, Action: proxy},
			{ID: "stun", Order: 2, Match: domain.Match{Protocols: []uint8{17}, DestinationPorts: []domain.PortRange{{First: 3478, Last: 3478}}}, Action: direct},
		}, "chnroutes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := domain.Policy{Default: &proxy, Rules: tc.rules}
			program := orderedPolicyProgram(orderedScope(), source)
			if err := appendLinuxOrderedRoutes(&program, source, policy, &program.DevicePolicy.Scope, orderedExits(), false, false, MaxRoutedAddressSetPrefixes); err != nil {
				t.Fatal(err)
			}
			// The first emitted native rule must belong to the policy's first rule.
			if len(program.Routes) == 0 || program.Routes[0].RuleID != tc.first {
				t.Fatalf("first native rule is %q, expected %q", program.Routes[0].RuleID, tc.first)
			}
			if _, _, err := RenderLinuxHostRouteNFT(program); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestOrderedLargeListWithSelector proves a large list routed to a candidate
// group publishes one selector and one set-backed route.
func TestOrderedLargeListWithSelector(t *testing.T) {
	prefixes := largePrefixList(16384)
	group := domain.Action{Kind: domain.ActionRoute, Egress: "direct", Alternatives: []string{"proxy"}}
	policy := domain.Policy{Default: &group, Rules: []domain.Rule{
		{ID: "chnroutes", Order: 1, Match: domain.Match{Destinations: prefixes}, Action: group},
	}}
	source := domain.LinuxForwardBlock{SubjectID: "observed-lan", Interface: "eth2", Source: netip.MustParsePrefix("10.64.10.11/32")}
	program := orderedPolicyProgram(orderedScope(), source)
	if err := appendLinuxOrderedRoutes(&program, source, policy, &program.DevicePolicy.Scope, orderedExits(), false, true, MaxRoutedAddressSetPrefixes); err != nil {
		t.Fatal(err)
	}
	if len(program.Selectors) != 1 || len(program.AddressSets) != 1 {
		t.Fatalf("expected one selector and one set, got %d/%d", len(program.Selectors), len(program.AddressSets))
	}
	if program.Routes[0].SelectorID != program.Selectors[0].ID || program.Routes[0].DestinationSet == "" {
		t.Fatal("the large-list route does not follow the published selector")
	}
	if _, _, err := RenderLinuxHostRouteNFT(program); err != nil {
		t.Fatal(err)
	}
}

// TestOrderedUnavailableEgressStopsAtManagedBlock proves a rule whose declared
// egress the node cannot reach never falls through to a later rule. Its
// destination stays inside the managed block: no route selection covers it, so
// the guard rules drop it instead of sending it through the default egress.
func TestOrderedUnavailableEgressStopsAtManagedBlock(t *testing.T) {
	prefix := netip.MustParsePrefix
	direct := domain.Action{Kind: domain.ActionRoute, Egress: "direct"}
	proxy := domain.Action{Kind: domain.ActionRoute, Egress: "proxy"}
	policy := domain.Policy{Default: &direct, Rules: []domain.Rule{
		{ID: "chnroutes", Order: 1, Match: domain.Match{Destinations: []netip.Prefix{prefix("11.0.0.0/8")}}, Action: proxy},
	}}
	source := domain.LinuxForwardBlock{SubjectID: "observed-lan", Interface: "eth2", Source: prefix("10.64.10.11/32")}
	scope := domain.LinuxBlockScope{SchemaVersion: domain.LinuxBlockScopeVersion,
		InternetDestinations: []netip.Prefix{prefix("11.0.0.0/8"), prefix("12.0.0.0/8")},
		InternalDestinations: []netip.Prefix{}, ManagementDestinations: []netip.Prefix{}}
	exits := orderedExits()
	unavailable := exits[linuxDeviceEgressKey{"proxy", domain.PathIPv4}]
	unavailable.Unavailable = true
	exits[linuxDeviceEgressKey{"proxy", domain.PathIPv4}] = unavailable
	program := orderedPolicyProgram(scope, source)
	if err := appendLinuxOrderedRoutes(&program, source, policy, &program.DevicePolicy.Scope, exits, false, false, MaxRoutedAddressSetPrefixes); err != nil {
		t.Fatal(err)
	}
	// The default action still runs, but only outside the blocked range.
	first, last := prefix("11.0.0.0/8").Addr(), prefix("255.255.255.255/32").Addr()
	if end := domain.LastPrefixAddress(prefix("11.0.0.0/8")); end.IsValid() {
		last = end
	}
	for _, route := range program.Routes {
		if route.RuleID != "default" || route.Egress != "eth1" {
			t.Fatalf("the blocked rule produced a route: %+v", route)
		}
		if route.Destination.Compare(first) >= 0 && route.LastDestination().Compare(last) <= 0 {
			t.Fatal("the default route still covers the blocked destination")
		}
	}
	if len(program.Routes) == 0 || program.Routes[len(program.Routes)-1].LastDestination().Compare(domain.LastPrefixAddress(prefix("12.0.0.0/8"))) != 0 {
		t.Fatal("the default route lost its unblocked range")
	}
	if len(program.UnavailableEgresses) == 0 || program.UnavailableEgresses[0].EgressID != "proxy" {
		t.Fatal("the unavailable egress is not reported")
	}
	forward, prerouting, err := RenderLinuxHostRouteNFT(program)
	if err != nil {
		t.Fatal(err)
	}
	// The prerouting chain must never mark the blocked destination for direct.
	if strings.Contains(string(prerouting), "11.0.0.0") || strings.Contains(string(prerouting), "11.255.255.255") {
		t.Fatal("the prerouting chain still marks the blocked destination")
	}
	if !strings.Contains(string(forward), "12.0.0.0") {
		t.Fatal("the forward guard lost the default route")
	}
}

// TestOrderedBlockPredicatesAndIPv6 proves the two remaining ordered-path
// shapes: a destination-only block rule excludes its range positionally, and a
// block rule with protocol or port predicates is refused with a diagnostic
// instead of silently widening the block.
func TestOrderedBlockPredicatesAndIPv6(t *testing.T) {
	prefix := netip.MustParsePrefix
	direct := domain.Action{Kind: domain.ActionRoute, Egress: "direct"}
	source := domain.LinuxForwardBlock{SubjectID: "observed-lan", Interface: "eth2", Source: prefix("10.64.10.11/32")}
	scope := domain.LinuxBlockScope{SchemaVersion: domain.LinuxBlockScopeVersion,
		InternetDestinations: []netip.Prefix{prefix("11.0.0.0/8")},
		InternalDestinations: []netip.Prefix{}, ManagementDestinations: []netip.Prefix{}}

	// A destination-only block removes its range from later rules.
	blocked := domain.Action{Kind: domain.ActionBlock}
	policy := domain.Policy{Default: &direct, Rules: []domain.Rule{
		{ID: "deny", Order: 1, Match: domain.Match{Destinations: []netip.Prefix{prefix("11.1.0.0/16")}}, Action: blocked},
		{ID: "allow", Order: 2, Match: domain.Match{Destinations: []netip.Prefix{prefix("11.0.0.0/8")}}, Action: direct},
	}}
	program := orderedPolicyProgram(scope, source)
	if err := appendLinuxOrderedRoutes(&program, source, policy, &program.DevicePolicy.Scope, orderedExits(), false, false, MaxRoutedAddressSetPrefixes); err != nil {
		t.Fatal(err)
	}
	blockedFirst, blockedLast := netip.MustParseAddr("11.1.0.0"), domain.LastPrefixAddress(prefix("11.1.0.0/16"))
	for _, route := range program.Routes {
		for _, span := range routeDestinationIntervals(program, route) {
			if span.First.Compare(blockedLast) <= 0 && span.Last.Compare(blockedFirst) >= 0 {
				t.Fatalf("a later rule still covers the blocked range: %+v (%+v)", route, span)
			}
		}
	}
	if _, _, err := RenderLinuxHostRouteNFT(program); err != nil {
		t.Fatal(err)
	}

	// A negated destination predicate cannot become one set-backed rule.
	negated := domain.Policy{Default: &direct, Rules: []domain.Rule{
		{ID: "not", Order: 1, Match: domain.Match{Destinations: []netip.Prefix{prefix("11.0.0.0/8")}, NegateDestinations: true}, Action: direct},
	}}
	if err := appendLinuxOrderedRoutes(&program, source, negated, &program.DevicePolicy.Scope, orderedExits(), false, false, MaxRoutedAddressSetPrefixes); err == nil {
		t.Fatal("a negated destination compiled")
	}

	// A block rule with protocol or port predicates is refused.
	scoped := domain.Policy{Default: &direct, Rules: []domain.Rule{
		{ID: "udp-block", Order: 1, Match: domain.Match{Protocols: []uint8{17}, DestinationPorts: []domain.PortRange{{First: 3478, Last: 3478}}}, Action: blocked},
	}}
	if err := appendLinuxOrderedRoutes(&program, source, scoped, &program.DevicePolicy.Scope, orderedExits(), false, false, MaxRoutedAddressSetPrefixes); err == nil {
		t.Fatal("a block rule with a port predicate compiled")
	}

	// An IPv6 large list becomes one set and one ordered route.
	// Members vary inside the /48 prefix itself and are separated so none is
	// adjacent; adjacency would merge them into one prefix and hide the set.
	v6 := make([]netip.Prefix, 0, 1000)
	for i := range 1000 {
		v6 = append(v6, netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, byte(i / 128), byte((i % 128) * 2)}), 48))
	}
	v6scope := domain.LinuxBlockScope{SchemaVersion: domain.LinuxBlockScopeVersion,
		InternetDestinations: []netip.Prefix{prefix("2001:db8::/32")},
		InternalDestinations: []netip.Prefix{}, ManagementDestinations: []netip.Prefix{}}
	v6source := domain.LinuxForwardBlock{SubjectID: "observed-lan", Interface: "eth2", Source: prefix("2001:db8:1::10/128")}
	v6policy := domain.Policy{Default: &direct, Rules: []domain.Rule{
		{ID: "chnroutes", Order: 1, Match: domain.Match{Destinations: v6}, Action: direct},
	}}
	v6exits := map[linuxDeviceEgressKey]LinuxDevicePolicyEgress{
		{"direct", domain.PathIPv6}: {ID: "direct", LeaseID: "direct", Interface: "eth1", Family: domain.PathIPv6,
			Gateway: netip.MustParseAddr("2001:db8:2::1"),
			Slot:    domain.LinuxMeshSlot{Mark: 1, Mask: 255, Table: 10001, LookupPriority: 80, TerminalPriority: 81}, MaxPacketBytes: 1380},
	}
	v6program := orderedPolicyProgram(v6scope, v6source)
	if err := appendLinuxOrderedRoutes(&v6program, v6source, v6policy, &v6program.DevicePolicy.Scope, v6exits, false, false, MaxRoutedAddressSetPrefixes); err != nil {
		t.Fatal(err)
	}
	if len(v6program.AddressSets) != 1 || len(v6program.AddressSets[0].Prefixes) != len(v6) {
		t.Fatalf("an IPv6 large list did not compile to one set: %d sets", len(v6program.AddressSets))
	}
	if _, _, err := RenderLinuxHostRouteNFT(v6program); err != nil {
		t.Fatal(err)
	}
}

// TestOrderedSetRequiresOneTable proves a set-backed rule is refused when the
// prerouting and forwarding chains live in different tables: the interval set is
// created in the forwarding table, so a classifier in another table cannot
// resolve it.
func TestOrderedSetRequiresOneTable(t *testing.T) {
	prefix := netip.MustParsePrefix
	direct := domain.Action{Kind: domain.ActionRoute, Egress: "direct"}
	// The scope must admit enough prefixes that one rule holds a set.
	scope := domain.LinuxBlockScope{SchemaVersion: domain.LinuxBlockScopeVersion,
		InternetDestinations: []netip.Prefix{prefix("11.0.0.0/8")},
		InternalDestinations: []netip.Prefix{}, ManagementDestinations: []netip.Prefix{}}
	policy := domain.Policy{Default: &direct, Rules: []domain.Rule{
		{ID: "chnroutes", Order: 1, Match: domain.Match{Destinations: largePrefixList(1000)}, Action: direct},
	}}
	source := domain.LinuxForwardBlock{SubjectID: "observed-lan", Interface: "eth2", Source: prefix("11.64.10.11/32")}
	program := orderedPolicyProgram(scope, source)
	exits := map[linuxDeviceEgressKey]LinuxDevicePolicyEgress{
		{"direct", domain.PathIPv4}: {ID: "direct", LeaseID: "direct", Interface: "eth1", Family: domain.PathIPv4,
			Gateway: netip.MustParseAddr("11.0.0.1"),
			Slot:    domain.LinuxMeshSlot{Mark: 1, Mask: 255, Table: 10001, LookupPriority: 80, TerminalPriority: 81}, MaxPacketBytes: 1380},
	}
	if err := appendLinuxOrderedRoutes(&program, source, policy, &program.DevicePolicy.Scope, exits, false, false, MaxRoutedAddressSetPrefixes); err != nil {
		t.Fatal(err)
	}
	if len(program.AddressSets) != 1 || program.Routes[0].DestinationSet == "" {
		t.Fatalf("the sample did not produce a set-backed route: %d sets", len(program.AddressSets))
	}
	if _, _, err := RenderLinuxHostRouteNFT(program); err != nil {
		t.Fatal(err)
	}
	program.Prerouting.Table = "other"
	if _, _, err := RenderLinuxHostRouteNFT(program); err == nil {
		t.Fatal("a set-backed rule compiled across two tables")
	}
}

// TestAddressSetBudgetAboveProductLimitIsRejected proves a node that declares
// more prefixes than the product supports is refused, not silently clamped, so
// it never believes it planned a list the kernel cannot hold.
func TestAddressSetBudgetAboveProductLimitIsRejected(t *testing.T) {
	if _, err := routedAddressSetBudget(MaxRoutedAddressSetPrefixes + 1); err == nil {
		t.Fatal("an over-limit budget was accepted")
	}
	if budget, err := routedAddressSetBudget(0); err != nil || budget != MaxRoutedAddressSetPrefixes {
		t.Fatalf("the default budget changed: %d %v", budget, err)
	}
	if budget, err := routedAddressSetBudget(1024); err != nil || budget != 1024 {
		t.Fatalf("a declared budget inside the limit changed: %d %v", budget, err)
	}
}

// TestAddressSetMembersRejectNestingAndAdjacency proves the set validator
// refuses a member list the installed kernel set could not match exactly:
// repeated, nested or adjacent members would collapse.
func TestAddressSetMembersRejectNestingAndAdjacency(t *testing.T) {
	prefix := netip.MustParsePrefix
	program := orderedPolicyProgram(orderedScope(), domain.LinuxForwardBlock{
		SubjectID: "role", Interface: "eth2", Source: prefix("11.64.10.11/32")})
	for _, tc := range []struct {
		name   string
		member []netip.Prefix
	}{
		{"repeated", []netip.Prefix{prefix("11.0.0.0/8"), prefix("11.0.0.0/8")}},
		{"nested", []netip.Prefix{prefix("11.0.0.0/8"), prefix("11.1.0.0/16")}},
		{"adjacent", []netip.Prefix{prefix("11.0.0.0/9"), prefix("11.128.0.0/9")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name, err := LinuxRoutedAddressSetName(tc.member)
			if err != nil {
				t.Fatal(err)
			}
			program.AddressSets = []domain.LinuxRoutedAddressSet{{Name: name, Prefixes: tc.member}}
			if validRoutedAddressSets(program) {
				t.Fatalf("%s members were accepted", tc.name)
			}
		})
	}
	// A separated list is accepted.
	separated := []netip.Prefix{prefix("11.0.0.0/8"), prefix("13.0.0.0/8")}
	name, err := LinuxRoutedAddressSetName(separated)
	if err != nil {
		t.Fatal(err)
	}
	program.AddressSets = []domain.LinuxRoutedAddressSet{{Name: name, Prefixes: separated}}
	program.Routes = nil
	if !validRoutedAddressSets(program) {
		t.Fatal("a canonical separated list was refused")
	}
}

// TestOrderedRuleDoesNotRelaxOtherSource proves the first-match relaxation is
// per selection: a program holding one ordered source keeps the disjoint
// requirement for a selection from another source.
func TestOrderedRuleDoesNotRelaxOtherSource(t *testing.T) {
	prefix := netip.MustParsePrefix
	direct := domain.Action{Kind: domain.ActionRoute, Egress: "direct"}
	source := domain.LinuxForwardBlock{SubjectID: "ordered-lan", Interface: "eth2", Source: prefix("11.64.10.11/32")}
	policy := domain.Policy{Default: &direct, Rules: []domain.Rule{
		{ID: "chnroutes", Order: 1, Match: domain.Match{Destinations: largePrefixList(1000)}, Action: direct},
	}}
	scope := domain.LinuxBlockScope{SchemaVersion: domain.LinuxBlockScopeVersion,
		InternetDestinations: []netip.Prefix{prefix("11.0.0.0/8")},
		InternalDestinations: []netip.Prefix{}, ManagementDestinations: []netip.Prefix{}}
	exits := map[linuxDeviceEgressKey]LinuxDevicePolicyEgress{
		{"direct", domain.PathIPv4}: {ID: "direct", LeaseID: "direct", Interface: "eth1", Family: domain.PathIPv4,
			Gateway: netip.MustParseAddr("11.0.0.1"),
			Slot:    domain.LinuxMeshSlot{Mark: 1, Mask: 255, Table: 10001, LookupPriority: 80, TerminalPriority: 81}, MaxPacketBytes: 1380},
	}
	program := orderedPolicyProgram(scope, source)
	if err := appendLinuxOrderedRoutes(&program, source, policy, &program.DevicePolicy.Scope, exits, false, false, MaxRoutedAddressSetPrefixes); err != nil {
		t.Fatal(err)
	}
	// A legacy selection from another source covers part of the ordered range.
	legacySource := domain.LinuxForwardBlock{SubjectID: "legacy-lan", Interface: "eth3", Source: prefix("11.64.20.11/32")}
	legacy := domain.LinuxRouteSelection{SubjectID: "legacy-lan", RuleID: "legacy", EgressID: "direct", EgressLeaseID: "direct",
		Source: legacySource.Source.Addr(), Destination: prefix("11.0.0.0/8").Addr(), DestinationLast: domain.LastPrefixAddress(prefix("11.0.0.0/8")),
		Ingress: "eth3", Egress: "eth1", Gateway: netip.MustParseAddr("11.0.0.1"),
		Mark: 1, Mask: 255, Table: 10001, LookupPriority: 80, TerminalPriority: 81, MaxPacketBytes: 1380}
	program.ManagedSources = append(program.ManagedSources, legacySource)
	program.Routes = append(program.Routes, legacy)
	program.Routes = append(program.Routes, legacy)
	if _, _, err := RenderLinuxHostRouteNFT(program); err == nil {
		t.Fatal("two overlapping legacy selections from one source compiled")
	}
}

// TestSmallAndLargeListsEachCompileToOneIntervalSet verifies icsm-1600: every
// multi-prefix IP list (including small lists like steam/stun/ak/apple) compiles
// to one interval set and one route rule instead of one rule per prefix.
func TestSmallAndLargeListsEachCompileToOneIntervalSet(t *testing.T) {
	prefix := netip.MustParsePrefix
	all := largePrefixList(3998)
	at := 0
	take := func(n int) []netip.Prefix {
		s := all[at : at+n]
		at += n
		return s
	}
	direct := domain.Action{Kind: domain.ActionRoute, Egress: "direct"}
	proxy := domain.Action{Kind: domain.ActionRoute, Egress: "proxy"}
	policy := domain.Policy{Default: &proxy, Rules: []domain.Rule{
		{ID: "steam", Order: 1, Match: domain.Match{Destinations: take(51)}, Action: direct},
		{ID: "stun", Order: 2, Match: domain.Match{Destinations: take(82)}, Action: direct},
		{ID: "ak", Order: 3, Match: domain.Match{Destinations: take(12)}, Action: direct},
		{ID: "apple", Order: 4, Match: domain.Match{Destinations: take(4)}, Action: direct},
		{ID: "chnroutes", Order: 5, Match: domain.Match{Destinations: take(3849)}, Action: direct},
	}}
	scope := domain.LinuxBlockScope{SchemaVersion: domain.LinuxBlockScopeVersion,
		InternetDestinations: []netip.Prefix{prefix("0.0.0.0/0")},
		InternalDestinations: []netip.Prefix{}, ManagementDestinations: []netip.Prefix{}}
	source := domain.LinuxForwardBlock{SubjectID: "lan", Interface: "eth2", Source: prefix("10.64.10.11/32")}
	program := orderedPolicyProgram(scope, source)
	if err := appendLinuxOrderedRoutes(&program, source, policy, &program.DevicePolicy.Scope, orderedExits(), false, false, MaxRoutedAddressSetPrefixes); err != nil {
		t.Fatal(err)
	}
	if len(program.AddressSets) != 6 || len(program.Routes) != 6 {
		t.Fatalf("expected 6 interval sets and 6 routes (5 lists + default across non-contiguous internet space), got %d sets and %d routes", len(program.AddressSets), len(program.Routes))
	}
	for i := range 6 {
		if program.Routes[i].DestinationSet == "" {
			t.Fatalf("rule %s was not compiled to an interval set", program.Routes[i].RuleID)
		}
	}
	if _, _, err := RenderLinuxHostRouteNFT(program); err != nil {
		t.Fatal(err)
	}
}

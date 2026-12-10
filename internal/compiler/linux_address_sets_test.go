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
	if err := appendLinuxOrderedRoutes(&program, source, policy, orderedExits(), false, false, MaxRoutedAddressSetPrefixes); err != nil {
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
			if err := appendLinuxOrderedRoutes(&program, source, policy, orderedExits(), false, false, MaxRoutedAddressSetPrefixes); err != nil {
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
	if err := appendLinuxOrderedRoutes(&program, source, policy, orderedExits(), false, true, MaxRoutedAddressSetPrefixes); err != nil {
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

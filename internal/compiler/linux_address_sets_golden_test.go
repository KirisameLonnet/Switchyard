package compiler

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func goldenRoutedProgram() domain.LinuxRoutedProgram {
	return domain.LinuxRoutedProgram{
		NodeID: "node", NamespaceID: "root", NFTVersion: "1.1.7", GuardNextHop: true,
		Prerouting: domain.LinuxRouteChain{Table: "owned", Chain: "classify", LeaseID: "classify", BaseDigest: strings.Repeat("a", 64)},
		Forwarding: domain.LinuxRouteChain{Table: "owned", Chain: "guard", LeaseID: "guard", BaseDigest: strings.Repeat("b", 64)},
		ManagedSources: []domain.LinuxForwardBlock{
			{SubjectID: "role", Interface: "lan", Source: netip.MustParsePrefix("10.64.10.11/32")},
		},
		Routes: []domain.LinuxRouteSelection{{
			SubjectID: "role", RuleID: "chnroutes", EgressID: "direct", EgressLeaseID: "direct",
			Source: netip.MustParseAddr("10.64.10.11"), Ingress: "lan", Egress: "eth1",
			Gateway: netip.MustParseAddr("198.51.100.1"), DestinationSet: "sy_set_0123456789abcdef",
			Mark: 0x10000, Mask: 0xff0000, Table: 10001, LookupPriority: 80, TerminalPriority: 81, MaxPacketBytes: 1380,
		}},
		AddressSets: []domain.LinuxRoutedAddressSet{{
			Name:     "sy_set_0123456789abcdef",
			Prefixes: []netip.Prefix{netip.MustParsePrefix("11.0.0.0/24"), netip.MustParsePrefix("11.0.2.0/24")},
		}},
		DevicePolicy: &domain.LinuxRoutedDevicePolicy{Scope: domain.LinuxBlockScope{
			SchemaVersion:          domain.LinuxBlockScopeVersion,
			InternetDestinations:   []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
			InternalDestinations:   []netip.Prefix{},
			ManagementDestinations: []netip.Prefix{}}},
	}
}

// TestLinuxRoutedSetGolden renders the exact nft batch for a set-backed
// selection. The rule text must not carry any individual member; the set is
// the only place prefixes appear.
func TestLinuxRoutedSetGolden(t *testing.T) {
	program := goldenRoutedProgram()
	forward, prerouting, err := RenderLinuxHostRouteNFT(program)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(forward), "11.0.0.0") || strings.Contains(string(prerouting), "11.0.0.0") {
		t.Fatal("an individual set member leaked into the rule batch")
	}
	var batch struct {
		Nftables []map[string]any `json:"nftables"`
	}
	if json.Unmarshal(forward, &batch) != nil {
		t.Fatal("unmarshalable forward batch")
	}
	var lookupFound bool
	for _, entry := range batch.Nftables {
		add, _ := entry["add"].(map[string]any)
		rule, _ := add["rule"].(map[string]any)
		if rule == nil {
			continue
		}
		expressions, _ := rule["expr"].([]any)
		for _, expression := range expressions {
			match, _ := expression.(map[string]any)["match"].(map[string]any)
			if match != nil && match["right"] == "@sy_set_0123456789abcdef" {
				lookupFound = true
			}
		}
	}
	if !lookupFound {
		t.Fatal("no rule references the interval set")
	}
	const wantForward = `{"nftables":[{"flush":{"chain":{"family":"inet","name":"guard","table":"owned"}}}`
	if !strings.HasPrefix(string(forward), wantForward) {
		t.Fatalf("forward batch prefix changed: %s", string(forward)[:min(len(forward), 160)])
	}
}

// TestLinuxAddressSetNameIsContentAddressed proves the set name binds the
// member list, so an installed set is never rewritten in place.
func TestLinuxAddressSetNameIsContentAddressed(t *testing.T) {
	first, err := LinuxRoutedAddressSetName([]netip.Prefix{
		netip.MustParsePrefix("11.0.0.0/24"), netip.MustParsePrefix("11.0.2.0/24")})
	if err != nil {
		t.Fatal(err)
	}
	reordered, err := LinuxRoutedAddressSetName([]netip.Prefix{
		netip.MustParsePrefix("11.0.2.0/24"), netip.MustParsePrefix("11.0.0.0/24")})
	if err != nil || first != reordered {
		t.Fatalf("member order changed the set identity: %q %q %v", first, reordered, err)
	}
	changed, err := LinuxRoutedAddressSetName([]netip.Prefix{netip.MustParsePrefix("11.0.0.0/24")})
	if err != nil || changed == first {
		t.Fatal("a different member list reused the set name")
	}
	// Adjacent prefixes canonicalize, so an equivalent cover keeps the name.
	merged, err := LinuxRoutedAddressSetName([]netip.Prefix{
		netip.MustParsePrefix("11.0.0.0/24"), netip.MustParsePrefix("11.0.1.0/24")})
	half, err2 := LinuxRoutedAddressSetName([]netip.Prefix{netip.MustParsePrefix("11.0.0.0/23")})
	if err != nil || err2 != nil || merged != half {
		t.Fatal("an equivalent prefix cover changed the set identity")
	}
}

// TestOPNsensePolicyTableGolden renders the exact declaration and rule text.
// The rule count and rendered line count must not depend on the member count.
func TestOPNsensePolicyTableGolden(t *testing.T) {
	render := func(count int) (string, []domain.OPNsensePolicyTable, domain.OPNsensePolicyProgram) {
		model, _ := opnsensePolicyFixture()
		model.Sources = []domain.OPNsensePolicySource{{SubjectID: "global", InterfaceKey: "opt3", Device: "wg1",
			Source: netip.MustParsePrefix("10.66.20.11/32")}}
		program, err := CompileOPNsensePolicyProgram("tenant", largeOPNsensePolicy(largePrefixList(count)), model)
		if err != nil {
			t.Fatal(err)
		}
		return string(RenderOPNsensePolicy(program)), OPNsensePolicyTables(program), program
	}
	// Both samples exceed the table threshold inside one rule, so both take the
	// ordered large-list path. A smaller list keeps its inline rendering.
	rendered, tables, program := render(600)
	large, largeTables, largeProgram := render(8000)
	if len(tables) > 2 || len(largeTables) > 2 || len(program.Rules) > 2 || len(largeProgram.Rules) > 2 {
		t.Fatalf("rule or table count grew with the member count: %d/%d vs %d/%d",
			len(program.Rules), len(tables), len(largeProgram.Rules), len(largeTables))
	}
	if len(large) < 8*len(rendered) {
		// The declaration grows; nothing else may.
		t.Fatalf("the large rendering is not dominated by its table declaration: %d vs %d bytes", len(rendered), len(large))
	}
	for _, item := range []struct {
		text    string
		tables  []domain.OPNsensePolicyTable
		program domain.OPNsensePolicyProgram
	}{{rendered, tables, program}, {large, largeTables, largeProgram}} {
		lines := strings.Count(item.text, "\n")
		if lines != len(item.tables)+len(item.program.Rules) {
			t.Fatalf("rendered line count %d is not one declaration per table plus one per rule", lines)
		}
	}
	lines := strings.Split(strings.TrimSuffix(rendered, "\n"), "\n")
	if len(lines) != len(tables)+len(program.Rules) {
		t.Fatalf("expected one declaration per table plus one line per rule, got %d lines", len(lines))
	}
	for i, table := range tables {
		if !strings.HasPrefix(lines[i], "table <"+table.Name+"> persist { ") {
			t.Fatalf("unexpected declaration: %s", lines[i][:min(len(lines[i]), 120)])
		}
		// The declaration carries every member and nothing else.
		body := strings.TrimSuffix(strings.TrimPrefix(lines[i], "table <"+table.Name+"> persist { "), " }")
		members := strings.Split(body, ", ")
		if len(members) != len(table.Members) {
			t.Fatalf("declaration lists %d members, table holds %d", len(members), len(table.Members))
		}
		for j, member := range table.Members {
			if members[j] != member.String() {
				t.Fatalf("declaration member %d is %q, expected %q", j, members[j], member)
			}
		}
	}
	routed := 0
	for i, rule := range program.Rules {
		line := lines[len(tables)+i]
		table := OPNsensePolicyRuleTableName(rule)
		if rule.Action == domain.ActionRoute {
			routed++
		}
		// A destination above the threshold is always one table reference,
		// never an inline list that grows with the member count.
		if table != "" && !strings.Contains(line, "to <"+table+">") {
			t.Fatalf("a large destination was not lowered to its table: %s", line[:min(len(line), 160)])
		}
		if !strings.HasSuffix(line, `label "`+rule.UUID+`"`) {
			t.Fatalf("unexpected rule label: %s", line[:min(len(line), 160)])
		}
		if strings.Contains(line, "length") || strings.Contains(line, "max-len") {
			t.Fatalf("OPNsense PF rule must not filter on packet length: %s", line)
		}
	}
	if routed == 0 {
		t.Fatal("the fixture produced no routed rule")
	}
	// A member appears in its own declaration only, never in a rule.
	for _, member := range tables[0].Members {
		if strings.Contains(lines[len(tables)], member.String()) {
			t.Fatal("a table member was repeated in a rule line")
		}
	}
}

// TestOPNsenseSmallListKeepsInlineRendering proves a list at or below the table
// threshold keeps its inline destination rendering, so an already signed program
// whose merged list stays small never changes shape.
func TestOPNsenseSmallListKeepsInlineRendering(t *testing.T) {
	model, _ := opnsensePolicyFixture()
	model.Sources = []domain.OPNsensePolicySource{{SubjectID: "global", InterfaceKey: "opt3", Device: "wg1",
		Source: netip.MustParsePrefix("10.66.20.11/32")}}
	program, err := CompileOPNsensePolicyProgram("tenant", largeOPNsensePolicy(largePrefixList(100)), model)
	if err != nil {
		t.Fatal(err)
	}
	if tables := OPNsensePolicyTables(program); len(tables) != 0 {
		t.Fatalf("a small list became %d tables", len(tables))
	}
	for _, rule := range program.Rules {
		if rule.TableBacked {
			t.Fatal("a small rule is marked table-backed")
		}
	}
	rendered := string(RenderOPNsensePolicy(program))
	if strings.Contains(rendered, "table <sy_pt_") {
		t.Fatal("a small list rendered a table declaration")
	}
}

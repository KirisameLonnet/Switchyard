package compiler

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func largeOPNsensePolicy(prefixes []netip.Prefix) domain.Policy {
	block := domain.Action{Kind: domain.ActionBlock}
	return domain.Policy{Default: &block, Rules: []domain.Rule{
		{ID: "large", Order: 1, Match: domain.Match{Destinations: prefixes},
			Action: domain.Action{Kind: domain.ActionRoute, Egress: "proxy"}},
	}}
}

func TestOPNsenseLargePrefixListUsesOneTable(t *testing.T) {
	model, _ := opnsensePolicyFixture()
	model.Sources = []domain.OPNsensePolicySource{{SubjectID: "global", InterfaceKey: "opt3", Device: "wg1", Source: netip.MustParsePrefix("10.66.20.11/32")}}
	prefixes := largePrefixList(10000)
	program, err := CompileOPNsensePolicyProgram("tenant", largeOPNsensePolicy(prefixes), model)
	if err != nil {
		t.Fatal(err)
	}
	if len(program.Rules) == 0 {
		t.Fatal("no rule emitted")
	}
	tableRules := 0
	for _, rule := range program.Rules {
		if OPNsensePolicyRuleTableName(rule) != "" {
			tableRules++
		}
	}
	if tableRules != len(program.Rules) {
		t.Fatalf("%d of %d rules still list prefixes inline", len(program.Rules)-tableRules, len(program.Rules))
	}
	tables := OPNsensePolicyTables(program)
	if len(tables) != 1 || len(tables[0].Members) != len(prefixes) {
		t.Fatalf("expected one table with %d members, got %d tables", len(prefixes), len(tables))
	}
	rendered := string(RenderOPNsensePolicy(program))
	if !strings.HasPrefix(rendered, "table <"+tables[0].Name+"> persist {") {
		t.Fatal("the table declaration does not precede the rules")
	}
	if !strings.Contains(rendered, " to <"+tables[0].Name+">") {
		t.Fatal("the rule does not reference the table")
	}
	for _, row := range OPNsensePolicyRows(program) {
		if row["destination_net"] != tables[0].Name {
			t.Fatalf("automation row destination is %q, expected the table name", row["destination_net"])
		}
	}
	// Rendering must not grow with the prefix count in rule text.
	if strings.Count(rendered, "\n") > len(program.Rules)+4 {
		t.Fatalf("rendered rule text grew with the member count: %d lines", strings.Count(rendered, "\n"))
	}
}

// TestOPNsenseDefaultRouteEgressWithLargeList proves a route default action is
// the last ordered class: the large list becomes one table and the default
// follows it, so no rule has to require a blocked default.
func TestOPNsenseDefaultRouteEgressWithLargeList(t *testing.T) {
	model, _ := opnsensePolicyFixture()
	model.Sources = []domain.OPNsensePolicySource{{SubjectID: "global", InterfaceKey: "opt3", Device: "wg1", Source: netip.MustParsePrefix("10.66.20.11/32")}}
	prefixes := largePrefixList(10000)
	direct := domain.Action{Kind: domain.ActionRoute, Egress: "direct"}
	policy := domain.Policy{Default: &direct, Rules: []domain.Rule{
		{ID: "chnroutes", Order: 1, Match: domain.Match{Destinations: prefixes},
			Action: domain.Action{Kind: domain.ActionRoute, Egress: "proxy"}},
	}}
	program, err := CompileOPNsensePolicyProgram("tenant", policy, model)
	if err != nil {
		t.Fatal(err)
	}
	if len(program.Rules) != 2 {
		t.Fatalf("expected one list class and one default class, got %d", len(program.Rules))
	}
	if OPNsensePolicyRuleTableName(program.Rules[0]) == "" || program.Rules[0].RuleID != "chnroutes" {
		t.Fatal("the large list is not the first table-backed class")
	}
	if program.Rules[1].RuleID != "default" || program.Rules[1].EgressID != "direct" || OPNsensePolicyRuleTableName(program.Rules[1]) != "" {
		t.Fatalf("the default action is not the last class: %#v", program.Rules[1])
	}
	rendered := string(RenderOPNsensePolicy(program))
	table := OPNsensePolicyRuleTableName(program.Rules[0])
	if !strings.HasPrefix(rendered, "table <"+table+"> persist {") {
		t.Fatal("the table declaration does not precede the rules")
	}
}

// TestOPNsenseLargeListKeepsPredicatesAndOrder proves the PF table path keeps
// a policy's rule order, port predicate and source predicate: PF evaluates rows
// in order and stops at the first match, so a port rule listed first stays
// first and only the large destination becomes a table.
func TestOPNsenseLargeListKeepsPredicatesAndOrder(t *testing.T) {
	prefix := netip.MustParsePrefix
	model, _ := opnsensePolicyFixture()
	model.Sources = []domain.OPNsensePolicySource{
		{SubjectID: "domestic", InterfaceKey: "lan", Device: "vtnet2", Source: prefix("10.64.20.11/32")},
		{SubjectID: "global", InterfaceKey: "opt3", Device: "wg1", Source: prefix("10.66.20.11/32")},
	}
	large := largePrefixList(10000)
	direct := domain.Action{Kind: domain.ActionRoute, Egress: "direct"}
	global := domain.Action{Kind: domain.ActionRoute, Egress: "proxy"}
	policy := domain.Policy{Default: &direct, Rules: []domain.Rule{
		{ID: "stun", Order: 1, Match: domain.Match{Sources: []netip.Prefix{prefix("10.66.20.11/32")},
			Protocols: []uint8{17}, DestinationPorts: []domain.PortRange{{First: 3478, Last: 3478}}}, Action: direct},
		{ID: "chnroutes", Order: 2, Match: domain.Match{Sources: []netip.Prefix{prefix("10.66.20.11/32")}, Destinations: large}, Action: global},
	}}
	program, err := CompileOPNsensePolicyProgram("tenant", policy, model)
	if err != nil {
		t.Fatal(err)
	}
	// Only the global source is subject to these two rules; the domestic
	// source falls through to the default route.
	var globalRows []domain.OPNsensePolicyRule
	for _, rule := range program.Rules {
		if rule.Source == prefix("10.66.20.11/32") {
			globalRows = append(globalRows, rule)
		}
	}
	if len(globalRows) != 3 || globalRows[0].RuleID != "stun" || globalRows[0].Ports == nil || globalRows[0].Ports.First != 3478 ||
		globalRows[1].RuleID != "chnroutes" || OPNsensePolicyRuleTableName(globalRows[1]) == "" || globalRows[2].RuleID != "default" {
		t.Fatalf("PF rows lost rule order, predicates or the default fallback: %d rows", len(globalRows))
	}
	if OPNsensePolicyRuleTableName(globalRows[0]) != "" {
		t.Fatal("a short port rule became a table")
	}
	for _, rule := range program.Rules {
		if rule.Source == prefix("10.64.20.11/32") && rule.RuleID != "default" {
			t.Fatalf("a rule scoped to another source leaked into this source's rows: %q", rule.RuleID)
		}
	}
	rendered := string(RenderOPNsensePolicy(program))
	tables := OPNsensePolicyTables(program)
	if len(tables) != 1 || len(tables[0].Members) != len(large) {
		t.Fatalf("expected one table holding the large list, got %d", len(tables))
	}
	lines := strings.Split(strings.TrimSuffix(rendered, "\n"), "\n")
	var portLine, tableLine int
	for i, line := range lines {
		if strings.Contains(line, "port = 3478") {
			portLine = i
		}
		if strings.HasPrefix(line, "pass") && strings.Contains(line, "<"+tables[0].Name+">") {
			tableLine = i
		}
	}
	if portLine == 0 || tableLine <= portLine {
		t.Fatalf("the port rule does not precede the table rule: %d vs %d", portLine, tableLine)
	}
}

// TestOPNsenseLargeListWithSelector proves a large list routed to an approved
// candidate group preinstalls one table-backed row per candidate. Exactly one
// row is enabled, so a switch is one vendor-model commit and PF keeps first-
// match order within the group's own rows.
func TestOPNsenseLargeListWithSelector(t *testing.T) {
	prefix := netip.MustParsePrefix
	model, _ := opnsensePolicyFixture()
	model.Sources = []domain.OPNsensePolicySource{{SubjectID: "global", InterfaceKey: "opt3", Device: "wg1", Source: prefix("10.66.20.11/32")}}
	large := largePrefixList(10000)
	group := domain.Action{Kind: domain.ActionRoute, Egress: "direct", Alternatives: []string{"proxy"}}
	policy := domain.Policy{Default: &group, Rules: []domain.Rule{
		{ID: "chnroutes", Order: 1, Match: domain.Match{Destinations: large}, Action: group},
	}}
	program, err := CompileOPNsensePolicyProgram("tenant", policy, model)
	if err != nil {
		t.Fatal(err)
	}
	table := OPNsensePolicyTables(program)
	if len(table) != 1 || len(table[0].Members) != len(large) {
		t.Fatalf("expected one table holding the large list, got %d", len(table))
	}
	// One row per candidate for the rule, and one for the default group.
	candidates := 0
	enabled := 0
	selector := ""
	for _, rule := range program.Rules {
		if rule.RuleID != "chnroutes" {
			continue
		}
		if rule.SelectorID == "" || rule.CandidatePosition == nil {
			t.Fatalf("a candidate row lost its selector binding: %#v", rule)
		}
		if selector == "" {
			selector = rule.SelectorID
		} else if selector != rule.SelectorID {
			t.Fatal("one policy group published two selector IDs")
		}
		candidates++
		if !rule.Disabled {
			enabled++
		}
		if OPNsensePolicyRuleTableName(rule) != table[0].Name {
			t.Fatal("a candidate row does not reference the group's table")
		}
	}
	if candidates != 2 || enabled != 1 {
		t.Fatalf("expected two preinstalled candidates with one enabled, got %d/%d", candidates, enabled)
	}
	rendered := string(RenderOPNsensePolicy(program))
	if !strings.HasPrefix(rendered, "table <"+table[0].Name+"> persist {") {
		t.Fatal("the table declaration does not precede the rules")
	}
	// Only enabled candidates are rendered rules; disabled ones stay in the
	// vendor model.
	renderedRules := 0
	for _, line := range strings.Split(strings.TrimSuffix(rendered, "\n"), "\n") {
		if !strings.HasPrefix(line, "table <") {
			renderedRules++
		}
	}
	enabledRules := 0
	for _, rule := range program.Rules {
		if !rule.Disabled {
			enabledRules++
		}
	}
	if renderedRules != enabledRules {
		t.Fatalf("expected %d rendered rules, got %d", enabledRules, renderedRules)
	}
}

// TestOPNsensePolicyTableMembersMatchNativeAliasOrder proves the member strings
// a node sends match the native alias model's requirement exactly: canonical
// prefixes in strict byte order with no duplicates. Numeric order differs here
// (1.0.8.0 sorts after 1.0.32.0 as bytes), so a numeric order fails the
// native model for every real routing table.
func TestOPNsensePolicyTableMembersMatchNativeAliasOrder(t *testing.T) {
	// Numeric order is 1.0.0.0/22, 1.0.8.0/24, 1.0.32.0/19; byte order puts
	// 1.0.32.0/19 before 1.0.8.0/24, which is the chnroutes shape.
	members := []netip.Prefix{
		netip.MustParsePrefix("1.0.0.0/22"),
		netip.MustParsePrefix("1.0.8.0/24"),
		netip.MustParsePrefix("1.0.32.0/19"),
	}
	table := domain.OPNsensePolicyTable{Name: OPNsensePolicyTableName("clients", "chnroutes", 32), Members: members}
	strings := OPNsensePolicyTableMembers(table)
	if len(strings) != len(members) {
		t.Fatalf("member count changed: %d", len(strings))
	}
	last := ""
	for i, member := range strings {
		parsed, err := netip.ParsePrefix(member)
		if err != nil || parsed != parsed.Masked() || parsed.String() != member {
			t.Fatalf("member %d is not a canonical prefix: %q", i, member)
		}
		if member <= last {
			t.Fatalf("member %d %q does not strictly increase after %q", i, member, last)
		}
		last = member
	}
	// The native model rejects the numeric order this sample would produce.
	if !slices.IsSortedFunc(slices.Clone(members), func(a, b netip.Prefix) int { return a.Compare(b) }) {
		t.Fatal("the sample is not numeric-sorted, so it cannot prove the difference")
	}
	numeric := make([]string, 0, len(members))
	for _, member := range members {
		numeric = append(numeric, member.String())
	}
	if slices.Equal(numeric, strings) {
		t.Fatal("members are still sent in numeric order")
	}
}

// TestOPNsenseOwnedTableNameIsStablePerRule proves the table identity follows
// the rule, not its members: a refresh keeps the name, the row UUID and the PF
// label, and two rules, leases or families never share a table.
func TestOPNsenseOwnedTableNameIsStablePerRule(t *testing.T) {
	name := OPNsensePolicyTableName("clients", "chnroutes", 32)
	if !validOPNsensePolicyTableName(name) {
		t.Fatalf("invalid table name %q", name)
	}
	for _, other := range []string{OPNsensePolicyTableName("clients", "steam", 32), OPNsensePolicyTableName("other", "chnroutes", 32),
		OPNsensePolicyTableName("clients", "chnroutes", 128)} {
		if other == name {
			t.Fatal("two rule sources share one table name")
		}
	}
	rule := domain.OPNsensePolicyRule{Destinations: largePrefixList(1000), TableBacked: true, Table: name}
	if OPNsensePolicyRuleTableName(rule) != name {
		t.Fatal("the rule does not report its table")
	}
	// A row the ordered path did not emit keeps its inline rendering.
	rule.TableBacked = false
	if OPNsensePolicyRuleTableName(rule) != "" {
		t.Fatal("an inline row reports a table")
	}
}

// TestOPNsenseMemberRefreshKeepsRowsAndTableNames compiles two versions of the
// same list sources whose members differ and requires identical rows, UUIDs,
// table names and rendered rules; only the table members and the declarations
// may change.
func TestOPNsenseMemberRefreshKeepsRowsAndTableNames(t *testing.T) {
	prefix := netip.MustParsePrefix
	model, _ := opnsensePolicyFixture()
	model.Sources = []domain.OPNsensePolicySource{{SubjectID: "global", InterfaceKey: "opt3", Device: "wg1", Source: prefix("10.66.20.11/32")}}
	direct := domain.Action{Kind: domain.ActionRoute, Egress: "direct"}
	compile := func(first, count int) domain.OPNsensePolicyProgram {
		list := []netip.Prefix{}
		for _, p := range largePrefixList(1000)[first : first+count] {
			list = append(list, p)
		}
		program, err := CompileOPNsensePolicyProgram("tenant", domain.Policy{Default: &direct, Rules: []domain.Rule{
			{ID: "chnroutes", Order: 1, Match: domain.Match{Destinations: list}, Action: direct}}}, model)
		if err != nil {
			t.Fatal(err)
		}
		return program
	}
	a, b := compile(0, 900), compile(50, 900)
	if len(a.Rules) != len(b.Rules) {
		t.Fatal("a member refresh changed the rule count")
	}
	for i := range a.Rules {
		ra, rb := a.Rules[i], b.Rules[i]
		if ra.UUID != rb.UUID || ra.Table != rb.Table {
			t.Fatalf("row %d identity changed with its members", i)
		}
	}
	ta, tb := OPNsensePolicyTables(a), OPNsensePolicyTables(b)
	if len(ta) != 1 || len(tb) != 1 || ta[0].Name != tb[0].Name || slices.Equal(ta[0].Members, tb[0].Members) {
		t.Fatal("expected one table with the same name and different members")
	}
	if !validOPNsensePolicyTables(a) || !validOPNsensePolicyTables(b) {
		t.Fatal("a compiled program fails its own table validation")
	}
	rows := func(p domain.OPNsensePolicyProgram) string {
		var out []string
		for _, r := range OPNsensePolicyRows(p) {
			out = append(out, r["uuid"]+r["destination_net"])
		}
		return strings.Join(out, "|")
	}
	if rows(a) != rows(b) {
		t.Fatal("the vendor rows changed with the members")
	}
}

// TestOPNsenseLargeListSplitsProtocols proves a large list with a TCP and UDP
// predicate becomes one table-backed row per protocol, matching the Linux
// ordered compiler, instead of being refused.
func TestOPNsenseLargeListSplitsProtocols(t *testing.T) {
	prefix := netip.MustParsePrefix
	model, _ := opnsensePolicyFixture()
	model.Sources = []domain.OPNsensePolicySource{{SubjectID: "global", InterfaceKey: "opt3", Device: "wg1", Source: prefix("10.66.20.11/32")}}
	large := largePrefixList(1000)
	direct := domain.Action{Kind: domain.ActionRoute, Egress: "direct"}
	policy := domain.Policy{Default: &direct, Rules: []domain.Rule{
		{ID: "both", Order: 1, Match: domain.Match{Destinations: large, Protocols: []uint8{6, 17},
			DestinationPorts: []domain.PortRange{{First: 443, Last: 443}}}, Action: direct},
	}}
	program, err := CompileOPNsensePolicyProgram("tenant", policy, model)
	if err != nil {
		t.Fatal(err)
	}
	protocols := map[uint8]bool{}
	for _, rule := range program.Rules {
		if rule.RuleID != "both" {
			continue
		}
		if rule.Protocol == nil || rule.Ports == nil || rule.Ports.First != 443 {
			t.Fatalf("a protocol row lost its predicate: %#v", rule)
		}
		if OPNsensePolicyRuleTableName(rule) == "" {
			t.Fatal("a protocol row lost its table")
		}
		protocols[*rule.Protocol] = true
	}
	if !protocols[6] || !protocols[17] || len(protocols) != 2 {
		t.Fatalf("expected TCP and UDP rows, got %v", protocols)
	}
}

// TestOPNsenseLargeListBlockMatchesLinux proves the ordered PF path keeps the
// same ordering rule as Linux: a destination-only block is a first-match drop
// row of its own, and a block with protocol or port predicates is refused with
// the same diagnostic so neither platform silently widens the block.
func TestOPNsenseLargeListBlockMatchesLinux(t *testing.T) {
	prefix := netip.MustParsePrefix
	model, _ := opnsensePolicyFixture()
	model.Sources = []domain.OPNsensePolicySource{{SubjectID: "global", InterfaceKey: "opt3", Device: "wg1", Source: prefix("10.66.20.11/32")}}
	direct := domain.Action{Kind: domain.ActionRoute, Egress: "direct"}
	block := domain.Action{Kind: domain.ActionBlock}

	// A destination-only block is one drop row ahead of the large list.
	policy := domain.Policy{Default: &direct, Rules: []domain.Rule{
		{ID: "deny", Order: 1, Match: domain.Match{Destinations: []netip.Prefix{prefix("203.0.113.0/24")}}, Action: block},
		{ID: "large", Order: 2, Match: domain.Match{Destinations: largePrefixList(1000)}, Action: direct},
	}}
	program, err := CompileOPNsensePolicyProgram("tenant", policy, model)
	if err != nil {
		t.Fatal(err)
	}
	if len(program.Rules) == 0 || program.Rules[0].RuleID != "deny" || program.Rules[0].Action != domain.ActionBlock {
		t.Fatal("the destination-only block is not the first row")
	}
	// Rule lines follow the table declarations; the block row comes first.
	rendered := string(RenderOPNsensePolicy(program))
	lines := strings.Split(strings.TrimSuffix(rendered, "\n"), "\n")
	var ruleLines []string
	for _, line := range lines {
		if !strings.HasPrefix(line, "table <") {
			ruleLines = append(ruleLines, line)
		}
	}
	if len(ruleLines) != len(program.Rules) || !strings.HasPrefix(ruleLines[0], "block") ||
		!strings.Contains(ruleLines[0], program.Rules[0].UUID) {
		t.Fatalf("the block row is not the first rendered rule: %v", ruleLines)
	}

	// A block with a port predicate is refused, matching Linux.
	scoped := domain.Policy{Default: &direct, Rules: []domain.Rule{
		{ID: "udp-block", Order: 1, Match: domain.Match{Destinations: largePrefixList(1000),
			Protocols: []uint8{17}, DestinationPorts: []domain.PortRange{{First: 3478, Last: 3478}}}, Action: block},
	}}
	if _, err := CompileOPNsensePolicyProgram("tenant", scoped, model); err == nil {
		t.Fatal("a block with a port predicate compiled")
	}
}

package compiler

import (
	"reflect"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

// opnsenseCandidatesFixture is the fixed OPNsense model with one rule that has
// two approved candidates, so the group must be preinstalled and exactly one
// candidate enabled.
func opnsenseCandidatesFixture() (domain.OPNsensePolicyModel, domain.Policy) {
	model, policy := opnsensePolicyFixture()
	policy.Rules[0].Action.Alternatives = []string{"proxy"}
	return model, policy
}

func TestOPNsenseDNSCandidatesPreinstallWithOneEnabledRow(t *testing.T) {
	model, policy := opnsenseCandidatesFixture()
	program, err := CompileOPNsensePolicyProgram("tenant", policy, model)
	if err != nil {
		t.Fatal(err)
	}
	groups := OPNsensePolicySelectorGroups(program)
	if len(groups) != 1 || len(groups[0].Candidates) != 2 {
		t.Fatalf("the ordered candidates were not published: %+v", groups)
	}
	group := groups[0]
	if group.Candidates[0].EgressID != "direct" || group.Candidates[1].EgressID != "proxy" {
		t.Fatalf("the group lost the policy candidate order: %+v", group.Candidates)
	}
	if group.Family != domain.PathIPv4 {
		t.Fatalf("the group family is wrong: %+v", group)
	}
	enabled := 0
	for _, rule := range program.Rules {
		if rule.SelectorID != group.ID {
			continue
		}
		if !rule.Disabled {
			enabled++
			if rule.EgressID != "direct" {
				t.Fatalf("the initially enabled row is not the leading candidate: %+v", rule)
			}
		}
	}
	if enabled == 0 {
		t.Fatal("no candidate row is enabled")
	}
	// Only the enabled candidate may appear in the rendered PF ruleset: a
	// disabled candidate is preinstalled data, not loaded policy.
	rendered := string(RenderOPNsensePolicy(program))
	if strings.Contains(rendered, "PROXY") {
		t.Fatalf("a preinstalled but unselected candidate was rendered:\n%s", rendered)
	}
	rows := OPNsensePolicyRows(program)
	if len(rows) != len(program.Rules) {
		t.Fatalf("the vendor model lost a preinstalled row: %d != %d", len(rows), len(program.Rules))
	}
	disabled := 0
	for _, row := range rows {
		if row["enabled"] == "0" {
			disabled++
		}
	}
	if disabled == 0 {
		t.Fatal("no preinstalled candidate is disabled in the vendor model")
	}
}

// A switch only flips enablement: the candidate set, the UUIDs and the
// identities stay identical, so no recompile is needed and no unapproved
// egress can appear.
func TestOPNsenseSelectorSwitchIsOneEnablementFlip(t *testing.T) {
	model, policy := opnsenseCandidatesFixture()
	program, err := CompileOPNsensePolicyProgram("tenant", policy, model)
	if err != nil {
		t.Fatal(err)
	}
	group := OPNsensePolicySelectorGroups(program)[0]
	position, ok := OPNsensePolicySelectorPosition(program, group.ID)
	if !ok || position != 0 {
		t.Fatalf("the published position is not the initial one: %d %v", position, ok)
	}
	switched, err := SelectOPNsensePolicyPosition(program, group.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	moved, ok := OPNsensePolicySelectorPosition(switched, group.ID)
	if !ok || moved != 1 {
		t.Fatalf("the switch did not move the position: %d %v", moved, ok)
	}
	if len(switched.Rules) != len(program.Rules) {
		t.Fatal("the switch changed the preinstalled candidate set")
	}
	for index := range switched.Rules {
		if switched.Rules[index].UUID != program.Rules[index].UUID {
			t.Fatal("the switch changed row identities, which a native commit cannot express")
		}
	}
	rendered := string(RenderOPNsensePolicy(switched))
	// PF renders the device and next hop, not the gateway name.
	if !strings.Contains(rendered, "route-to (wg2 10.67.1.2)") || strings.Contains(rendered, "198.51.100.1") {
		t.Fatalf("the switched ruleset does not carry the new candidate:\n%s", rendered)
	}
	// A position outside this version is refused before any write.
	if _, err := SelectOPNsensePolicyPosition(program, group.ID, 7); err == nil {
		t.Fatal("an unapproved position was accepted")
	}
	if _, err := SelectOPNsensePolicyPosition(program, "ffffffffffffffff", 0); err == nil {
		t.Fatal("an unknown group was accepted")
	}
	// The original version is never mutated by a switch.
	if current, _ := OPNsensePolicySelectorPosition(program, group.ID); current != 0 {
		t.Fatal("the switch mutated the published version")
	}
}

// A single choice stays a fixed row: no group is published and no row is
// disabled, so an existing fixed-egress policy keeps its shape.
func TestOPNsenseSingleChoiceStaysFixed(t *testing.T) {
	model, policy := opnsensePolicyFixture()
	program, err := CompileOPNsensePolicyProgram("tenant", policy, model)
	if err != nil {
		t.Fatal(err)
	}
	if len(OPNsensePolicySelectorGroups(program)) != 0 {
		t.Fatal("a fixed egress published a selector group")
	}
	for _, rule := range program.Rules {
		if rule.SelectorID != "" || rule.Disabled {
			t.Fatalf("a fixed egress row carries selector state: %+v", rule)
		}
	}
}

// opnsenseSelectorRows projects a program into the owned rows configd returns,
// so the merge is exercised with exactly the vendor model's shape.
func opnsenseSelectorRows(program domain.OPNsensePolicyProgram) []string {
	rows := make([]string, 0, len(program.Rules))
	for _, fields := range OPNsensePolicyRows(program) {
		row := `<rule uuid="` + fields["uuid"] + `">`
		for _, key := range []string{"description", "sequence", "enabled", "action"} {
			row += `<` + key + `>` + fields[key] + `</` + key + `>`
		}
		rows = append(rows, row+`</rule>`)
	}
	return rows
}

func TestOPNsenseReplayKeepsTheAuthorizedSwitch(t *testing.T) {
	model, policy := opnsenseCandidatesFixture()
	published, err := CompileOPNsensePolicyProgram("tenant", policy, model)
	if err != nil {
		t.Fatal(err)
	}
	group := OPNsensePolicySelectorGroups(published)[0]
	switched, err := SelectOPNsensePolicyPosition(published, group.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	// Replaying the version merges the enabled candidate, so the approved
	// local switch survives instead of resetting to the initial position.
	merged, ok := MergeOPNsenseApprovedSelection(published, opnsenseSelectorRows(switched))
	if !ok || !reflect.DeepEqual(merged, switched) {
		t.Fatalf("the replay did not preserve the authorized switch: %+v %v", merged, ok)
	}
	// The merged program is the switch, and the published version is untouched.
	if position, ok := OPNsensePolicySelectorPosition(merged, group.ID); !ok || position != 1 {
		t.Fatalf("the merged program lost the switch: %d %v", position, ok)
	}
	if position, ok := OPNsensePolicySelectorPosition(published, group.ID); !ok || position != 0 {
		t.Fatalf("the merge mutated the published version: %d %v", position, ok)
	}
	// A program that is not this version is drift: another UUID, a missing
	// row, or two enabled candidates is refused rather than adopted.
	foreign := opnsenseSelectorRows(switched)
	foreign[0] = strings.Replace(foreign[0], `uuid="`, `uuid="0`, 1)
	if _, ok := MergeOPNsenseApprovedSelection(published, foreign); ok {
		t.Fatal("a foreign row set was merged into the version")
	}
	if _, ok := MergeOPNsenseApprovedSelection(published, opnsenseSelectorRows(switched)[1:]); ok {
		t.Fatal("a missing candidate row was merged into the version")
	}
	both, err := SelectOPNsensePolicyPosition(published, group.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	for index := range both.Rules {
		both.Rules[index].Disabled = false
	}
	if _, ok := MergeOPNsenseApprovedSelection(published, opnsenseSelectorRows(both)); ok {
		t.Fatal("a group with two enabled candidates was merged")
	}
}

// A replay must adopt only a selection the node recorded. A vendor UI change
// that enables another candidate is drift: it is refused, not silently adopted
// and not rewritten back.
func TestOPNsenseReplayRefusesAnUnrecordedSelection(t *testing.T) {
	model, policy := opnsenseCandidatesFixture()
	published, err := CompileOPNsensePolicyProgram("tenant", policy, model)
	if err != nil {
		t.Fatal(err)
	}
	group := OPNsensePolicySelectorGroups(published)[0]
	switched, err := SelectOPNsensePolicyPosition(published, group.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	rows := opnsenseSelectorRows(switched)
	// The node recorded position 1, and the appliance enables it.
	merged, observed, ok := MergeOPNsenseAuthorizedSelection(published, rows,
		map[string]domain.SelectorPosition{group.ID: 1})
	if !ok || !reflect.DeepEqual(merged, observed) || !reflect.DeepEqual(merged, switched) {
		t.Fatalf("the recorded selection was not adopted: %+v %+v %v", merged, observed, ok)
	}
	// The appliance enables position 1 but the node never recorded it: drift.
	if _, _, ok := MergeOPNsenseAuthorizedSelection(published, rows,
		map[string]domain.SelectorPosition{group.ID: 0}); ok {
		t.Fatal("an unrecorded selection was adopted")
	}
	if _, _, ok := MergeOPNsenseAuthorizedSelection(published, rows, nil); ok {
		t.Fatal("a missing record was adopted")
	}
}

// Item 11: a same-version replay adopts the position the node recorded for the
// group, not the published initial. A group without a recorded switch may only
// stay at the version's own initial; anything else is drift.
func TestOPNsenseReplayAdoptsTheRecordedPositionOnly(t *testing.T) {
	model, policy := opnsenseCandidatesFixture()
	published, err := CompileOPNsensePolicyProgram("tenant", policy, model)
	if err != nil {
		t.Fatal(err)
	}
	group := OPNsensePolicySelectorGroups(published)[0]
	switched, err := SelectOPNsensePolicyPosition(published, group.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	// The appliance enables the position the node recorded: adopted.
	if merged, observed, ok := MergeOPNsenseAuthorizedSelection(published, opnsenseSelectorRows(switched),
		map[string]domain.SelectorPosition{group.ID: 1}); !ok || !reflect.DeepEqual(merged, observed) {
		t.Fatalf("the recorded position was not adopted: %v", ok)
	}
	// The appliance enables the version's initial and nothing was recorded:
	// that is the initial, adopted.
	initial := opnsenseSelectorRows(published)
	if _, _, ok := MergeOPNsenseAuthorizedSelection(published, initial, nil); !ok {
		t.Fatal("the version's own initial was refused")
	}
	// The appliance enables a position the node never recorded while the
	// version's initial is different: drift.
	if _, _, ok := MergeOPNsenseAuthorizedSelection(published, opnsenseSelectorRows(switched), nil); ok {
		t.Fatal("an unrecorded switch was adopted")
	}
}

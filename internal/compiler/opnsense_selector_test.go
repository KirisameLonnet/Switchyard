package compiler

import (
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

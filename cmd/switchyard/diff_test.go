package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func diffArgs(base, candidate string) []string {
	return []string{"diff", "--tenant", "tenant", "--baseline-version", "v1", "--baseline-file", base, "--candidate-version", "v2", "--candidate-file", candidate}
}

func TestDiffChangesAndProvenance(t *testing.T) {
	base := fileWith(t, fixture)
	changed := strings.Replace(fixture, `"order":1`, `"order":3`, 1)
	changed = strings.Replace(changed, `"id":"leaf"`, `"id":"new-leaf"`, 1)
	changed = strings.Replace(changed, `"defaultAction":{"kind":"block"}`, `"defaultAction":{"kind":"route","egress":"primary","alternatives":["backup"]}`, 1)
	candidate := fileWith(t, changed)
	var out bytes.Buffer
	if err := run(diffArgs(base, candidate), &out); err != nil {
		t.Fatal(err)
	}
	var got diffResult
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Mode != "offline-resolved-rule-diff" || got.Installable || !strings.Contains(got.Notice, "concrete packet predicates") || got.TenantID != "tenant" || got.Baseline.Version != "v1" || got.Candidate.Version != "v2" || len(got.Baseline.Digest) != 64 || got.Baseline.Digest == got.Candidate.Digest || !got.DefaultChanged || got.CandidateDefault.Egress != "primary" {
		t.Fatalf("invalid diff metadata: %#v", got)
	}
	if impact := got.PolicyImpact; impact.Status != compiler.PolicyImpactComplete || impact.Classes == 0 || impact.Changed != 0 {
		t.Fatalf("changed but shadowed default should have no flow impact: %+v", impact)
	}
	if !reflect.DeepEqual(got.BaselineOrder, []string{"first", "later"}) || !reflect.DeepEqual(got.CandidateOrder, []string{"later", "first"}) || len(got.Rules) != 1 {
		t.Fatalf("order or rule changes missing: %#v", got)
	}
	rule := got.Rules[0]
	if rule.RuleID != "first" || rule.Kind != compiler.RuleChanged || !reflect.DeepEqual(rule.Fields, []string{"order", "provenance.sources"}) || rule.Before == nil || rule.After == nil || rule.Before.Provenance.Sources[1].GroupPaths[0][0].MemberID != "leaf" || rule.After.Provenance.Sources[1].GroupPaths[0][0].MemberID != "new-leaf" {
		t.Fatalf("missing rule provenance: %#v", rule)
	}
	var again bytes.Buffer
	if err := run(diffArgs(base, candidate), &again); err != nil || !bytes.Equal(out.Bytes(), again.Bytes()) {
		t.Fatal("diff is nondeterministic")
	}
}

func TestDiffAddedRemovedAndNumericProtocols(t *testing.T) {
	base := fileWith(t, fixture)
	candidate := fileWith(t, `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"rules":[{"id":"new","order":1,"match":{"protocols":[6,17],"destinationPorts":[{"first":80,"last":81}]},"action":{"kind":"block"}}],"addressGroups":[]}`)
	var out bytes.Buffer
	if err := run(diffArgs(base, candidate), &out); err != nil {
		t.Fatal(err)
	}
	var got diffResult
	if json.Unmarshal(out.Bytes(), &got) != nil || len(got.Rules) != 3 || got.Rules[0].Kind != compiler.RuleRemoved || got.Rules[1].Kind != compiler.RuleRemoved || got.Rules[2].Kind != compiler.RuleAdded || got.Rules[2].After == nil {
		t.Fatal("added or removed rule missing")
	}
	if !reflect.DeepEqual(got.Rules[2].After.Match.Protocols, []uint16{6, 17}) || !reflect.DeepEqual(got.Rules[2].After.Match.DestinationPorts, []diffPort{{80, 81}}) || !strings.Contains(out.String(), `"protocols":[6,17]`) {
		t.Fatal("protocols or ports are not represented as numbers")
	}
}

func TestDiffNegatedMatchFields(t *testing.T) {
	baseContent := `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"rules":[{"id":"r","order":1,"match":{"sources":["192.0.2.0/24"],"destinations":["198.51.100.0/24"],"protocols":[6],"destinationPorts":[{"first":80,"last":81}]},"action":{"kind":"block"}}],"addressGroups":[]}`
	candidateContent := strings.Replace(baseContent, `"sources":[`, `"negateSources":true,"negateDestinations":true,"negateProtocols":true,"negateDestinationPorts":true,"sources":[`, 1)
	base, candidate := fileWith(t, baseContent), fileWith(t, candidateContent)
	var out bytes.Buffer
	if err := run(diffArgs(base, candidate), &out); err != nil {
		t.Fatal(err)
	}
	var got diffResult
	if json.Unmarshal(out.Bytes(), &got) != nil || len(got.Rules) != 1 || got.Rules[0].Before == nil || got.Rules[0].After == nil {
		t.Fatal("negation diff missing")
	}
	change := got.Rules[0]
	if !reflect.DeepEqual(change.Fields, []string{"match.negateSources", "match.negateDestinations", "match.negateProtocols", "match.negateDestinationPorts"}) {
		t.Fatalf("wrong negation fields: %v", change.Fields)
	}
	a, b := change.Before.Match, change.After.Match
	if a.NegateSources || a.NegateDestinations || a.NegateProtocols || a.NegateDestinationPorts || !b.NegateSources || !b.NegateDestinations || !b.NegateProtocols || !b.NegateDestinationPorts {
		t.Fatal("incorrect negation JSON mapping")
	}
}

type shortDiffWriter struct{}

func (shortDiffWriter) Write(data []byte) (int, error) { return len(data) - 1, nil }

func TestDiffDetectsShortWrite(t *testing.T) {
	base := fileWith(t, fixture)
	if err := run(diffArgs(base, base), shortDiffWriter{}); err == nil || err.Error() != "cannot write diff output" {
		t.Fatal("short output write was not reported")
	}
}

func TestDiffInvalidInputsDoNotOutputOrLeak(t *testing.T) {
	base := fileWith(t, fixture)
	bad := fileWith(t, strings.Replace(fixture, `"tenantId":"tenant"`, `"tenantId":"other"`, 1))
	oversized := fileWith(t, strings.Repeat("x", compiler.MaxIntentSnapshotBytes+1))
	secret := fileWith(t, `{"private":"credential"}`)
	for _, args := range [][]string{
		diffArgs(base, bad), diffArgs(bad, base), diffArgs(base, oversized), diffArgs(base, secret),
		append(diffArgs(base, base), "--tenant", "tenant"), append(diffArgs(base, base), "unexpected"), diffArgs(base, "/not/a/private/path"),
	} {
		var out bytes.Buffer
		err := run(args, &out)
		if err == nil || out.Len() != 0 || strings.Contains(err.Error(), base) || strings.Contains(err.Error(), "/not/a/private/path") || strings.Contains(err.Error(), "credential") {
			t.Fatalf("invalid input leaked or wrote output: %v", err)
		}
	}
}

func TestDiffOutputBudgetFailsBeforeEncoding(t *testing.T) {
	longID := strings.Repeat("x", 1<<20)
	path := make([]domain.AddressGroupStep, 8)
	for i := range path {
		path[i].GroupID = longID
	}
	view := &compiler.ResolvedRuleView{AddressSources: domain.RuleAddressSources{Sources: []domain.PolicyAddressSource{{GroupSources: []domain.AddressGroupSource{{Path: path}}}}}}
	diff := compiler.ResolvedRuleDiff{Rules: []compiler.ResolvedRuleChange{{RuleID: "r", Before: view}}}
	if encoded, err := encodeDiff(diff, maxDiffOutputBytes); err == nil || encoded != nil {
		t.Fatal("oversized expansion was encoded")
	}
}

func TestDiffOversizedExpandedOutputIsNotPublished(t *testing.T) {
	base := fileWith(t, `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"rules":[],"addressGroups":[]}`)
	groupID := strings.Repeat("g", 3400)
	var input strings.Builder
	fmt.Fprintf(&input, `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"rules":[{"id":"r","order":1,"match":{"sourceGroups":[{"tenantId":"tenant","groupId":%q}]},"action":{"kind":"block"}}],"addressGroups":[{"tenantId":"tenant","id":%q,"members":[`, groupID, groupID)
	for i := 0; i < 2600; i++ {
		if i != 0 {
			input.WriteByte(',')
		}
		fmt.Fprintf(&input, `{"id":"m%d","prefix":"10.0.%d.%d"}`, i, i/256, i%256)
	}
	input.WriteString(`]}]}`)
	candidate := fileWith(t, input.String())
	var out bytes.Buffer
	err := run(diffArgs(base, candidate), &out)
	if err == nil || err.Error() != "diff output exceeds size limit" || out.Len() != 0 {
		t.Fatalf("large diff was published: %v", err)
	}
}

func TestGoRunDiff(t *testing.T) {
	base := fileWith(t, fixture)
	candidate := fileWith(t, fixture)
	command := exec.Command("go", append([]string{"run", "."}, diffArgs(base, candidate)...)...)
	data, err := command.Output()
	if err != nil {
		t.Fatalf("go run failed: %v", err)
	}
	var got diffResult
	if json.Unmarshal(data, &got) != nil || got.Installable || got.TenantID != "tenant" || got.DefaultChanged || len(got.Rules) != 0 {
		t.Fatal("invalid CLI diff output")
	}
}

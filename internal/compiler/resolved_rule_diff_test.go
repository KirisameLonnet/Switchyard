package compiler

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func diffSnapshots(base, candidate string) (domain.Snapshot, domain.Snapshot) {
	a, b := intentSnapshot([]byte(base)), intentSnapshot([]byte(candidate))
	a.Version = "baseline-7"
	b.Version = "candidate-8"
	return a, b
}

func TestResolvedRuleDiffUnchangedAndStable(t *testing.T) {
	base, candidate := diffSnapshots(intentFixture, intentFixture)
	got, err := DiffResolvedIntent("tenant", base, candidate)
	if err != nil {
		t.Fatal(err)
	}
	if got.TenantID != "tenant" || got.Baseline.Version != "baseline-7" || got.Candidate.Version != "candidate-8" || got.Baseline.Digest != base.Digest || got.Candidate.Digest != candidate.Digest || got.DefaultChanged || len(got.Rules) != 0 || !slices.Equal(got.BaselineOrder, []string{"first", "later"}) || !slices.Equal(got.BaselineOrder, got.CandidateOrder) {
		t.Fatalf("wrong identical diff: %#v", got)
	}
	first, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		other, err := DiffResolvedIntent("tenant", base, candidate)
		if err != nil {
			t.Fatal(err)
		}
		next, err := json.Marshal(other)
		if err != nil || string(first) != string(next) {
			t.Fatal("non-deterministic diff")
		}
	}
	var document map[string]any
	if err := json.Unmarshal([]byte(intentFixture), &document); err != nil {
		t.Fatal(err)
	}
	rules := document["rules"].([]any)
	rules[0], rules[1] = rules[1], rules[0]
	reorderedBytes, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	_, physicalReorder := diffSnapshots(intentFixture, string(reorderedBytes))
	reorderedDiff, err := DiffResolvedIntent("tenant", base, physicalReorder)
	if err != nil || len(reorderedDiff.Rules) != 0 || !slices.Equal(reorderedDiff.BaselineOrder, reorderedDiff.CandidateOrder) || reorderedDiff.Baseline.Digest == reorderedDiff.Candidate.Digest {
		t.Fatal("physical JSON ordering changed resolved-rule diff")
	}
	// Changes to an unreferenced group are deliberately outside this result.
	withUnused := strings.Replace(intentFixture, `"addressGroups":[`, `"addressGroups":[{"tenantId":"tenant","id":"unused","members":[{"id":"u","prefix":"203.0.113.0/24"}]},`, 1)
	_, other := diffSnapshots(intentFixture, withUnused)
	got, err = DiffResolvedIntent("tenant", base, other)
	if err != nil || len(got.Rules) != 0 || got.DefaultChanged || got.Baseline.Digest == got.Candidate.Digest {
		t.Fatal("unreferenced group scope not preserved")
	}
}

func TestResolvedRuleDiffChangesAndProvenance(t *testing.T) {
	changed := strings.Replace(intentFixture, `"order":10`, `"order":30`, 1)
	changed = strings.Replace(changed, `"egress":"default"`, `"egress":"new-default"`, 1)
	changed = strings.Replace(changed, `"prefix":"192.0.2.1"`, `"prefix":"198.51.100.1"`, 1)
	changed = strings.Replace(changed, `"egress":"primary"`, `"egress":"other"`, 1)
	base, candidate := diffSnapshots(intentFixture, changed)
	got, err := DiffResolvedIntent("tenant", base, candidate)
	if err != nil {
		t.Fatal(err)
	}
	if !got.DefaultChanged || got.BaselineDefault.Egress != "default" || got.CandidateDefault.Egress != "new-default" || !slices.Equal(got.CandidateOrder, []string{"later", "first"}) || len(got.Rules) != 1 {
		t.Fatalf("missing changes: %#v", got)
	}
	rule := got.Rules[0]
	if rule.RuleID != "first" || rule.Kind != RuleChanged || rule.Before == nil || rule.After == nil || !slices.Equal(rule.Fields, []string{"order", "match.sources", "provenance.sources", "action.egress"}) {
		t.Fatalf("wrong changed fields: %#v", rule)
	}
	beforeSources, afterSources := rule.Before.AddressSources.Sources, rule.After.AddressSources.Sources
	if len(beforeSources) != 2 || len(afterSources) != 2 || beforeSources[1].GroupSources[0].Path[1].MemberID != "leaf" || afterSources[1].GroupSources[0].Path[1].MemberID != "leaf" {
		t.Fatal("address provenance missing")
	}
	// Changing a group member ID while retaining its prefix changes provenance.
	pathOnly := strings.Replace(intentFixture, `"id":"leaf"`, `"id":"new-leaf"`, 1)
	_, candidate = diffSnapshots(intentFixture, pathOnly)
	got, err = DiffResolvedIntent("tenant", base, candidate)
	if err != nil || len(got.Rules) != 1 || !slices.Equal(got.Rules[0].Fields, []string{"provenance.sources"}) {
		t.Fatalf("group path change: %#v %v", got, err)
	}
}

func TestResolvedRuleDiffAddedRemovedAndIndependentResults(t *testing.T) {
	newIntent := `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"rules":[{"id":"new","order":1,"match":{},"action":{"kind":"block"}}],"addressGroups":[]}`
	base, candidate := diffSnapshots(intentFixture, newIntent)
	got, err := DiffResolvedIntent("tenant", base, candidate)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Rules) != 3 || got.Rules[0].RuleID != "first" || got.Rules[0].Kind != RuleRemoved || got.Rules[0].Before == nil || got.Rules[0].After != nil || got.Rules[1].RuleID != "later" || got.Rules[1].Kind != RuleRemoved || got.Rules[2].RuleID != "new" || got.Rules[2].Kind != RuleAdded || got.Rules[2].Before != nil || got.Rules[2].After == nil || !got.DefaultChanged {
		t.Fatalf("added/removed: %#v", got)
	}
	got.Rules[0].Before.Rule.Action.Alternatives[0] = "modified"
	got.BaselineDefault.Egress = "modified"
	again, err := DiffResolvedIntent("tenant", base, candidate)
	if err != nil || again.Rules[0].Before.Rule.Action.Alternatives[0] != "backup" || again.BaselineDefault.Egress != "default" {
		t.Fatal("result aliases subsequent analysis")
	}
	// Modifying source bytes after return must not alter the already-produced result.
	prior, _ := json.Marshal(again)
	base.Content[0] = '!'
	candidate.Content[0] = '!'
	later, _ := json.Marshal(again)
	if string(prior) != string(later) {
		t.Fatal("result aliases input bytes")
	}
}

func TestResolvedRuleDiffRejectsInvalidEitherSide(t *testing.T) {
	base, candidate := diffSnapshots(intentFixture, intentFixture)
	wrongDigest := candidate
	wrongDigest.Digest = strings.Repeat("0", 64)
	cross := intentSnapshot([]byte(strings.ReplaceAll(intentFixture, `"tenant"`, `"other"`)))
	oversized := intentSnapshot(make([]byte, MaxIntentSnapshotBytes+1))
	malformed := intentSnapshot([]byte(`{"schemaVersion":"switchyard.intent.v1","schemaVersion":"switchyard.intent.v1"}`))
	for _, pair := range [][2]domain.Snapshot{{wrongDigest, candidate}, {base, wrongDigest}, {cross, candidate}, {base, cross}, {oversized, candidate}, {base, oversized}, {malformed, candidate}, {base, malformed}} {
		got, err := DiffResolvedIntent("tenant", pair[0], pair[1])
		if err != ErrInvalidResolvedRuleDiff || !reflect.DeepEqual(got, ResolvedRuleDiff{}) {
			t.Fatal("invalid input returned partial result")
		}
	}
	if _, err := DiffResolvedIntent("", base, candidate); err != ErrInvalidResolvedRuleDiff {
		t.Fatal("missing expected tenant accepted")
	}
}

func TestResolvedRuleDiffDoesNotCompareDiagnostics(t *testing.T) {
	// Duplicate identical direct sources normalize to the same resolved match
	// and provenance, while diagnostics retain the duplicate input location.
	duplicate := strings.Replace(intentFixture, `"sources":["192.0.2.8/24"]`, `"sources":["192.0.2.8/24","192.0.2.8/24"]`, 1)
	base, candidate := diffSnapshots(intentFixture, duplicate)
	before, err := AnalyzeIntentSnapshot("tenant", base)
	if err != nil {
		t.Fatal(err)
	}
	after, err := AnalyzeIntentSnapshot("tenant", candidate)
	if err != nil {
		t.Fatal(err)
	}
	if reflect.DeepEqual(before.Diagnostics, after.Diagnostics) {
		t.Fatal("fixture must change diagnostics")
	}
	found := false
	for _, diagnostic := range after.Diagnostics {
		if diagnostic.Code == domain.IntentDuplicateMatchValue && diagnostic.RuleID == "first" && slices.Equal(diagnostic.Fields, []string{"match.sources"}) {
			found = true
		}
	}
	if !found {
		t.Fatal("missing duplicate-source diagnostic")
	}
	got, err := DiffResolvedIntent("tenant", base, candidate)
	if err != nil || len(got.Rules) != 0 || got.DefaultChanged || !slices.Equal(got.BaselineOrder, got.CandidateOrder) {
		t.Fatalf("unexpected rule diff: %+v %v", got, err)
	}
}

func TestResolvedRuleDiffAlternativeOrderAndDestinationProvenance(t *testing.T) {
	withAlternatives := strings.Replace(intentFixture, `"alternatives":["backup"]`, `"alternatives":["backup","reserve"]`, 1)
	reversed := strings.Replace(withAlternatives, `"alternatives":["backup","reserve"]`, `"alternatives":["reserve","backup"]`, 1)
	base, candidate := diffSnapshots(withAlternatives, reversed)
	got, err := DiffResolvedIntent("tenant", base, candidate)
	if err != nil || len(got.Rules) != 1 || !slices.Equal(got.Rules[0].Fields, []string{"action.alternatives"}) {
		t.Fatalf("alternative order: %+v %v", got, err)
	}
	change := got.Rules[0]
	if change.Before == nil || change.After == nil || !slices.Equal(change.Before.Rule.Action.Alternatives, []string{"backup", "reserve"}) || !slices.Equal(change.After.Rule.Action.Alternatives, []string{"reserve", "backup"}) {
		t.Fatal("alternative order not retained")
	}
	destination := strings.Replace(intentFixture, `"sourceGroups":[{"tenantId":"tenant","groupId":"source"}]`, `"destinationGroups":[{"tenantId":"tenant","groupId":"source"}]`, 1)
	pathChange := strings.Replace(destination, `"id":"leaf"`, `"id":"new-leaf"`, 1)
	base, candidate = diffSnapshots(destination, pathChange)
	got, err = DiffResolvedIntent("tenant", base, candidate)
	if err != nil || len(got.Rules) != 1 || !slices.Equal(got.Rules[0].Fields, []string{"provenance.destinations"}) {
		t.Fatalf("destination origin: %+v %v", got, err)
	}
	rule := got.Rules[0]
	if rule.Before == nil || rule.After == nil || len(rule.Before.AddressSources.Destinations) != 1 || len(rule.After.AddressSources.Destinations) != 1 || rule.Before.AddressSources.Destinations[0].GroupSources[0].Path[1].MemberID != "leaf" || rule.After.AddressSources.Destinations[0].GroupSources[0].Path[1].MemberID != "new-leaf" {
		t.Fatal("destination provenance missing")
	}
	// Mutating nested baseline provenance must not alter the candidate side or
	// a separately computed result.
	rule.Before.AddressSources.Destinations[0].GroupSources[0].Path[1].MemberID = "modified"
	if rule.After.AddressSources.Destinations[0].GroupSources[0].Path[1].MemberID != "new-leaf" {
		t.Fatal("before and after provenance alias")
	}
	again, err := DiffResolvedIntent("tenant", base, candidate)
	if err != nil || again.Rules[0].Before.AddressSources.Destinations[0].GroupSources[0].Path[1].MemberID != "leaf" {
		t.Fatal("nested provenance aliases later result")
	}
}

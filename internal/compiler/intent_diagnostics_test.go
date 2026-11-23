package compiler

import (
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func diagnosticDocument(rules, groups string) string {
	return fmt.Sprintf(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"rules":[%s],"addressGroups":[%s]}`, rules, groups)
}

func TestIdenticalMatchShadowAfterExpansion(t *testing.T) {
	groups := `{"tenantId":"tenant","id":"g","members":[{"id":"m","prefix":"192.0.2.9/24"}]}`
	rules := `{"id":"later","order":20,"match":{"sources":["192.0.2.0/24"],"destinations":["2001:db8::1/32","198.51.100.0/24"],"protocols":[17,6,6],"destinationPorts":[{"first":443,"last":443},{"first":80,"last":80}],"negateSources":true,"negateDestinations":true,"negateProtocols":true,"negateDestinationPorts":true},"action":{"kind":"block"}},` +
		`{"id":"first","order":10,"match":{"sourceGroups":[{"tenantId":"tenant","groupId":"g"}],"destinations":["198.51.100.42/24","2001:db8::/32"],"protocols":[6,17],"destinationPorts":[{"first":80,"last":80},{"first":443,"last":443}],"negateSources":true,"negateDestinations":true,"negateProtocols":true,"negateDestinationPorts":true},"action":{"kind":"route","egress":"out"}}`
	got := diagnosticAnalysis(t, rules, groups)
	var shadows []domain.IntentDiagnostic
	for _, d := range got.Diagnostics {
		if d.Code == domain.IntentShadowedByIdenticalMatch {
			shadows = append(shadows, d)
		}
	}
	want := []domain.IntentDiagnostic{{Code: domain.IntentShadowedByIdenticalMatch, RuleID: "later", RelatedRuleID: "first", Fields: []string{"match"}}}
	if !reflect.DeepEqual(shadows, want) {
		t.Fatalf("shadows = %#v; want %#v", shadows, want)
	}
}

func TestIdenticalMatchKeyRequiresEveryFieldAndNegation(t *testing.T) {
	base := domain.Match{Sources: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Destinations: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, Protocols: []uint8{6}, DestinationPorts: []domain.PortRange{{First: 80, Last: 80}}}
	work := 0
	key, err := identicalMatchKey(base, &work)
	if err != nil {
		t.Fatal(err)
	}
	changes := []struct {
		name  string
		apply func(*domain.Match)
	}{
		{"source", func(m *domain.Match) { m.Sources = []netip.Prefix{netip.MustParsePrefix("192.0.3.0/24")} }},
		{"destination", func(m *domain.Match) { m.Destinations = []netip.Prefix{netip.MustParsePrefix("198.51.101.0/24")} }},
		{"protocol", func(m *domain.Match) { m.Protocols = []uint8{17} }},
		{"port", func(m *domain.Match) { m.DestinationPorts = []domain.PortRange{{First: 80, Last: 81}} }},
		{"negate source", func(m *domain.Match) { m.NegateSources = true }},
		{"negate destination", func(m *domain.Match) { m.NegateDestinations = true }},
		{"negate protocol", func(m *domain.Match) { m.NegateProtocols = true }},
		{"negate port", func(m *domain.Match) { m.NegateDestinationPorts = true }},
	}
	for _, tc := range changes {
		t.Run(tc.name, func(t *testing.T) {
			other := base
			tc.apply(&other)
			work := 0
			got, err := identicalMatchKey(other, &work)
			if err != nil || got == key {
				t.Fatalf("different match reported equal: %v", err)
			}
		})
	}
}

func TestIdenticalMatchRuleOrderAndConservativeDifferences(t *testing.T) {
	base := `{"sources":["192.0.2.1/24"],"protocols":[17,6]}`
	equivalent := `{"protocols":[6,17],"sources":["192.0.2.0/24"]}`
	different := `{"protocols":[6,17],"sources":["192.0.2.0/24"],"negateProtocols":true}`
	rule := func(id string, order int, match string) string {
		return fmt.Sprintf(`{"id":%q,"order":%d,"match":%s,"action":{"kind":"block"}}`, id, order, match)
	}
	rules := []string{rule("third", 30, equivalent), rule("other", 15, different), rule("first", 10, base), rule("second", 20, equivalent)}
	want := []domain.IntentDiagnostic{
		{Code: domain.IntentShadowedByIdenticalMatch, RuleID: "second", RelatedRuleID: "first", Fields: []string{"match"}},
		{Code: domain.IntentShadowedByIdenticalMatch, RuleID: "third", RelatedRuleID: "first", Fields: []string{"match"}},
	}
	for _, ordered := range [][]string{rules, {rules[2], rules[3], rules[1], rules[0]}} {
		got := diagnosticAnalysis(t, strings.Join(ordered, ","), "")
		if !reflect.DeepEqual(got.Diagnostics, want) {
			t.Fatalf("ordering changed or unequal match reported: %#v", got.Diagnostics)
		}
	}
}

func TestIdenticalMatchEqualityWorkLimit(t *testing.T) {
	match := domain.Match{Protocols: make([]uint8, MaxIntentMatchWork)}
	work := 0
	if _, err := identicalMatchKey(match, &work); err == nil {
		t.Fatal("over-limit input accepted")
	}
	doc := intentDocument{Rules: []intentRule{{ID: "r"}}}
	resolved := domain.ResolvedPolicy{Policy: domain.Policy{Rules: []domain.Rule{{ID: "r", Match: match}}}}
	got, err := analyzeIntentDiagnostics(doc, resolved)
	if err == nil || got != nil {
		t.Fatal("over-limit diagnostics returned a partial result")
	}
}

func diagnosticAnalysis(t *testing.T, rules, groups string) domain.IntentAnalysis {
	t.Helper()
	got, err := AnalyzeIntentSnapshot("tenant", intentSnapshot([]byte(diagnosticDocument(rules, groups))))
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestIntentDiagnosticsUnconditionalRuleShadowsLaterRules(t *testing.T) {
	rules := `{"id":"later","order":30,"match":{"sources":["192.0.2.0/24"]},"action":{"kind":"block"}},` +
		`{"id":"first","order":10,"match":{},"action":{"kind":"route","egress":"out"}},` +
		`{"id":"middle","order":20,"match":{"negateSources":false},"action":{"kind":"block"}}`
	got := diagnosticAnalysis(t, rules, "")
	want := []domain.IntentDiagnostic{
		{Code: domain.IntentShadowedByUnconditional, RuleID: "middle", RelatedRuleID: "first", Fields: []string{"match"}},
		{Code: domain.IntentShadowedByUnconditional, RuleID: "later", RelatedRuleID: "first", Fields: []string{"match"}},
	}
	if !reflect.DeepEqual(got.Diagnostics, want) {
		t.Fatalf("diagnostics = %#v; want %#v", got.Diagnostics, want)
	}
	// Reordering the input rules does not change diagnostics, because order is
	// taken from the explicit rule order rather than the JSON array position.
	reordered := `{"id":"middle","order":20,"match":{"negateSources":false},"action":{"kind":"block"}},` +
		`{"id":"later","order":30,"match":{"sources":["192.0.2.0/24"]},"action":{"kind":"block"}},` +
		`{"id":"first","order":10,"match":{},"action":{"kind":"route","egress":"out"}}`
	if other := diagnosticAnalysis(t, reordered, ""); !reflect.DeepEqual(other.Diagnostics, want) {
		t.Fatalf("rule array changed diagnostics: %#v", other.Diagnostics)
	}
}

func TestIntentDiagnosticsDisjointFamiliesThroughGroups(t *testing.T) {
	groups := `{"tenantId":"tenant","id":"src","members":[{"id":"v4","prefix":"192.0.2.0/24"}]},` +
		`{"tenantId":"tenant","id":"dst","members":[{"id":"v6","prefix":"2001:db8::/32"}]}`
	rules := `{"id":"mixed","order":10,"match":{"sourceGroups":[{"tenantId":"tenant","groupId":"src"}],"destinationGroups":[{"tenantId":"tenant","groupId":"dst"}]},"action":{"kind":"block"}}`
	got := diagnosticAnalysis(t, rules, groups)
	want := []domain.IntentDiagnostic{{Code: domain.IntentDisjointAddressFamilies, RuleID: "mixed", Fields: []string{"match.sourceGroups", "match.destinationGroups"}}}
	if !reflect.DeepEqual(got.Diagnostics, want) {
		t.Fatalf("group families = %#v; want %#v", got.Diagnostics, want)
	}
	for _, match := range []string{
		`{"sources":["192.0.2.0/24"],"negateSources":true,"destinations":["2001:db8::/32"]}`,
		`{"sources":["192.0.2.0/24"],"destinations":["2001:db8::/32"],"negateDestinations":true}`,
		`{"sources":["192.0.2.0/24","2001:db8::/32"],"destinations":["2001:db8::/32"]}`,
	} {
		rule := `{"id":"r","order":1,"match":` + match + `,"action":{"kind":"block"}}`
		if result := diagnosticAnalysis(t, rule, ""); len(result.Diagnostics) != 0 {
			t.Fatalf("unprovable family exclusion was reported: %#v", result.Diagnostics)
		}
	}
}

func TestIntentDiagnosticsPortProtocolCompatibility(t *testing.T) {
	for _, match := range []string{
		`{"protocols":[1,58],"destinationPorts":[{"first":80,"last":80}]}`,
		`{"protocols":[1],"destinationPorts":[{"first":80,"last":80}],"negateDestinationPorts":true}`,
	} {
		rule := `{"id":"icmp","order":1,"match":` + match + `,"action":{"kind":"block"}}`
		got := diagnosticAnalysis(t, rule, "")
		want := []domain.IntentDiagnostic{{Code: domain.IntentIncompatiblePortProtocol, RuleID: "icmp", Fields: []string{"match.protocols", "match.destinationPorts"}}}
		if !reflect.DeepEqual(got.Diagnostics, want) {
			t.Fatalf("port incompatibility = %#v; want %#v", got.Diagnostics, want)
		}
	}
	for _, match := range []string{
		`{"protocols":[1,6],"destinationPorts":[{"first":80,"last":80}]}`,
		`{"protocols":[1],"negateProtocols":true,"destinationPorts":[{"first":80,"last":80}]}`,
		`{"protocols":[1]}`,
		`{"destinationPorts":[{"first":80,"last":80}]}`,
	} {
		rule := `{"id":"r","order":1,"match":` + match + `,"action":{"kind":"block"}}`
		if result := diagnosticAnalysis(t, rule, ""); len(result.Diagnostics) != 0 {
			t.Fatalf("unproved port incompatibility: %#v", result.Diagnostics)
		}
	}
}

func TestIntentDiagnosticsOriginalDuplicateLocations(t *testing.T) {
	groups := `{"tenantId":"tenant","id":"g","members":[{"id":"leaf","prefix":"198.51.100.0/24"}]}`
	rule := `{"id":"r","order":1,"match":{` +
		`"sources":["192.0.2.1/24","192.0.2.0/24"],` +
		`"destinations":["198.51.100.1","198.51.100.1/32"],` +
		`"sourceGroups":[{"tenantId":"tenant","groupId":"g"},{"tenantId":"tenant","groupId":"g"}],` +
		`"destinationGroups":[{"tenantId":"tenant","groupId":"g"},{"tenantId":"tenant","groupId":"g"}],` +
		`"protocols":[6,6],"destinationPorts":[{"first":80,"last":80},{"first":80,"last":80}]},` +
		`"action":{"kind":"block"}}`
	got := diagnosticAnalysis(t, rule, groups)
	fields := []string{"match.destinationGroups", "match.destinationPorts", "match.destinations", "match.protocols", "match.sourceGroups", "match.sources"}
	if len(got.Diagnostics) != len(fields) {
		t.Fatalf("diagnostics = %#v", got.Diagnostics)
	}
	for i, field := range fields {
		want := domain.IntentDiagnostic{Code: domain.IntentDuplicateMatchValue, RuleID: "r", Fields: []string{field}, Locations: []domain.IntentLocation{{Field: field, Index: 0}, {Field: field, Index: 1}}}
		if !reflect.DeepEqual(got.Diagnostics[i], want) {
			t.Fatalf("diagnostic[%d] = %#v; want %#v", i, got.Diagnostics[i], want)
		}
	}
	// Resolved addresses are deduplicated; the diagnostic still points into the
	// original snapshot rather than inventing positions in normalized output.
	if len(got.Resolved.Policy.Rules[0].Match.Sources) != 2 {
		t.Fatalf("unexpected resolved sources: %#v", got.Resolved.Policy.Rules[0].Match.Sources)
	}
}

func TestIntentDiagnosticsBoundedWithoutPartialResult(t *testing.T) {
	protocols := strings.TrimSuffix(strings.Repeat("6,", MaxIntentDiagnostics+2), ",")
	rule := `{"id":"r","order":1,"match":{"protocols":[` + protocols + `]},"action":{"kind":"block"}}`
	doc := diagnosticDocument(rule, "")
	got, err := AnalyzeIntentSnapshot("tenant", intentSnapshot([]byte(doc)))
	if err == nil || !strings.Contains(err.Error(), "diagnostics exceed limit") || !reflect.DeepEqual(got, domain.IntentAnalysis{}) {
		t.Fatalf("diagnostic overflow must fail without partial analysis: %#v, %v", got, err)
	}
}

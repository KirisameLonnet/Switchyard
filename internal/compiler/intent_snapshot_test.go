package compiler

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

const intentFixture = `{
  "schemaVersion":"switchyard.intent.v1",
  "tenantId":"tenant",
  "defaultAction":{"kind":"route","egress":"default"},
  "rules":[
    {"id":"later","order":20,"match":{},"action":{"kind":"block"}},
    {"id":"first","order":10,
     "match":{"sources":["192.0.2.8/24"],"sourceGroups":[{"tenantId":"tenant","groupId":"source"}],"protocols":[6,17],"destinationPorts":[{"first":80,"last":443}]},
     "action":{"kind":"route","egress":"primary","alternatives":["backup"]}}
  ],
  "addressGroups":[
    {"tenantId":"tenant","id":"source","members":[{"id":"nested","group":{"tenantId":"tenant","groupId":"child"}}]},
    {"tenantId":"tenant","id":"child","members":[{"id":"leaf","prefix":"192.0.2.1"}]}
  ]
}`

func intentSnapshot(content []byte) domain.Snapshot {
	digest := sha256.Sum256(content)
	return domain.Snapshot{Kind: domain.SnapshotIntent, Version: "intent-1", Digest: hex.EncodeToString(digest[:]), Content: content}
}

func TestAnalyzeIntentSnapshotBindsBytesAndPreservesOrigins(t *testing.T) {
	in := intentSnapshot([]byte(intentFixture))
	got, err := AnalyzeIntentSnapshot("tenant", in)
	if err != nil {
		t.Fatal(err)
	}
	if got.SchemaVersion != IntentSnapshotSchemaVersion || got.Input.Kind != domain.SnapshotIntent || got.Input.Digest != in.Digest || got.Input.Version != in.Version || got.Resolved.TenantID != "tenant" {
		t.Fatalf("wrong input identity: %#v", got)
	}
	if len(got.Resolved.Policy.Rules) != 2 || got.Resolved.Policy.Rules[0].ID != "first" || got.Resolved.Policy.Rules[0].Order != 10 || got.Resolved.Policy.Rules[1].ID != "later" {
		t.Fatalf("rule identity/order not preserved: %#v", got.Resolved.Policy.Rules)
	}
	origins := got.Resolved.AddressSources[0].Sources
	if len(origins) != 2 || !origins[0].Direct || len(origins[1].GroupSources) != 1 || len(origins[1].GroupSources[0].Path) != 2 || origins[1].GroupSources[0].Path[1].MemberID != "leaf" {
		t.Fatalf("address provenance lost: %#v", origins)
	}
	before, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	in.Content[0] = '!'
	in.Version = "changed"
	if after, _ := json.Marshal(got); string(after) != string(before) {
		t.Fatal("analysis retained mutable snapshot content")
	}
	got.Resolved.Policy.Rules[0].Action.Alternatives[0] = "changed"
	again, err := AnalyzeIntentSnapshot("tenant", intentSnapshot([]byte(intentFixture)))
	if err != nil || again.Resolved.Policy.Rules[0].Action.Alternatives[0] != "backup" {
		t.Fatalf("returned result affected a later analysis: %#v, %v", again, err)
	}
}

func TestAnalyzeIntentSnapshotRejectsDigestAndBounds(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*domain.Snapshot)
	}{
		{"wrong kind", func(s *domain.Snapshot) { s.Kind = domain.SnapshotInventory }},
		{"blank version", func(s *domain.Snapshot) { s.Version = " " }},
		{"wrong digest", func(s *domain.Snapshot) { s.Digest = strings.Repeat("0", 64) }},
		{"uppercase digest", func(s *domain.Snapshot) { s.Digest = strings.ToUpper(s.Digest) }},
		{"tampered bytes", func(s *domain.Snapshot) { s.Content[0] = '!' }},
		{"empty content", func(s *domain.Snapshot) { s.Content = nil }},
		{"oversized content", func(s *domain.Snapshot) { s.Content = make([]byte, MaxIntentSnapshotBytes+1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := intentSnapshot([]byte(intentFixture))
			tc.change(&snapshot)
			got, err := AnalyzeIntentSnapshot("tenant", snapshot)
			if err == nil || !reflect.DeepEqual(got, domain.IntentAnalysis{}) {
				t.Fatalf("invalid snapshot returned analysis: %#v, %v", got, err)
			}
		})
	}
}

func TestAnalyzeIntentSnapshotRejectsSelfConsistentOtherTenant(t *testing.T) {
	foreign := intentSnapshot([]byte(strings.ReplaceAll(intentFixture, `"tenant"`, `"other"`)))
	if valid, err := AnalyzeIntentSnapshot("other", foreign); err != nil || valid.Resolved.TenantID != "other" {
		t.Fatalf("foreign fixture must be internally valid: %#v, %v", valid, err)
	}
	for _, expectedTenant := range []string{"", " ", "tenant"} {
		got, err := AnalyzeIntentSnapshot(expectedTenant, foreign)
		if err == nil || !reflect.DeepEqual(got, domain.IntentAnalysis{}) {
			t.Fatalf("expected scope %q accepted foreign snapshot: %#v, %v", expectedTenant, got, err)
		}
	}
}

func TestAnalyzeIntentSnapshotRejectsInvalidJSONAndSemantics(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
	}{
		{"unknown version", strings.Replace(intentFixture, "switchyard.intent.v1", "switchyard.intent.v2", 1)},
		{"unknown root", strings.Replace(intentFixture, `"tenantId":"tenant",`, `"tenantId":"tenant","extra":true,`, 1)},
		{"root casing alias", strings.Replace(intentFixture, `"schemaVersion"`, `"SchemaVersion"`, 1)},
		{"nested casing alias", strings.Replace(intentFixture, `"sourceGroups"`, `"SourceGroups"`, 1)},
		{"unknown nested", strings.Replace(intentFixture, `"sourceGroups"`, `"unknownGroups"`, 1)},
		{"duplicate root", strings.Replace(intentFixture, `"tenantId":"tenant",`, `"tenantId":"tenant","tenantId":"other",`, 1)},
		{"escaped duplicate", strings.Replace(intentFixture, `"tenantId":"tenant",`, `"tenantId":"tenant","\u0074enantId":"other",`, 1)},
		{"duplicate nested", strings.Replace(intentFixture, `"kind":"route","egress":"primary"`, `"kind":"route","kind":"block","egress":"primary"`, 1)},
		{"null document", `null`},
		{"null required object", strings.Replace(intentFixture, `"defaultAction":{"kind":"route","egress":"default"}`, `"defaultAction":null`, 1)},
		{"null optional scalar", strings.Replace(intentFixture, `"egress":"primary"`, `"egress":null`, 1)},
		{"null array element", strings.Replace(intentFixture, `"protocols":[6,17]`, `"protocols":[6,null]`, 1)},
		{"wrong primitive", strings.Replace(intentFixture, `"order":20`, `"order":"20"`, 1)},
		{"wrong array", strings.Replace(intentFixture, `"protocols":[6,17]`, `"protocols":"Bg=="`, 1)},
		{"fractional order", strings.Replace(intentFixture, `"order":20`, `"order":2.5`, 1)},
		{"protocol out of range", strings.Replace(intentFixture, `"protocols":[6,17]`, `"protocols":[256]`, 1)},
		{"port out of range", strings.Replace(intentFixture, `"last":443`, `"last":65536`, 1)},
		{"negative port", strings.Replace(intentFixture, `"first":80`, `"first":-1`, 1)},
		{"missing rule order", strings.Replace(intentFixture, `"order":20,`, ``, 1)},
		{"missing address library", strings.Replace(intentFixture, `"addressGroups":[`, `"other":[`, 1)},
		{"extra JSON", intentFixture + ` {}`},
		{"invalid UTF8", strings.Replace(intentFixture, `"tenant"`, `"`+string([]byte{0xff})+`"`, 1)},
		{"unpaired surrogate", strings.Replace(intentFixture, `"tenant"`, `"\ud800"`, 1)},
		{"unpaired low surrogate", strings.Replace(intentFixture, `"tenant"`, `"\udc00"`, 1)},
		{"group other tenant", strings.Replace(intentFixture, `"tenantId":"tenant","id":"child"`, `"tenantId":"other","id":"child"`, 1)},
		{"reference other tenant", strings.Replace(intentFixture, `"tenantId":"tenant","groupId":"source"`, `"tenantId":"other","groupId":"source"`, 1)},
		{"self cycle", strings.Replace(intentFixture, `"groupId":"child"`, `"groupId":"source"`, 1)},
		{"empty group", strings.Replace(intentFixture, `"members":[{"id":"leaf","prefix":"192.0.2.1"}]`, `"members":[]`, 1)},
		{"ambiguous member", strings.Replace(intentFixture, `"id":"leaf","prefix":"192.0.2.1"`, `"id":"leaf","prefix":"192.0.2.1","group":{"tenantId":"tenant","groupId":"source"}`, 1)},
		{"invalid prefix", strings.Replace(intentFixture, `"prefix":"192.0.2.1"`, `"prefix":"invalid"`, 1)},
		{"mapped prefix", strings.Replace(intentFixture, `"prefix":"192.0.2.1"`, `"prefix":"::ffff:192.0.2.1/128"`, 1)},
		{"blank egress", strings.Replace(intentFixture, `"egress":"primary"`, `"egress":" "`, 1)},
		{"block with route fields", strings.Replace(intentFixture, `"action":{"kind":"block"}`, `"action":{"kind":"block","alternatives":[]}`, 1)},
		{"negative match empty", strings.Replace(intentFixture, `"match":{}`, `"match":{"negateSources":true}`, 1)},
		{"explicit empty sources", strings.Replace(intentFixture, `"match":{}`, `"match":{"sources":[]}`, 1)},
		{"explicit empty source groups", strings.Replace(intentFixture, `"match":{}`, `"match":{"sourceGroups":[]}`, 1)},
		{"explicit empty destinations", strings.Replace(intentFixture, `"match":{}`, `"match":{"destinations":[]}`, 1)},
		{"explicit empty destination groups", strings.Replace(intentFixture, `"match":{}`, `"match":{"destinationGroups":[]}`, 1)},
		{"explicit empty protocols", strings.Replace(intentFixture, `"match":{}`, `"match":{"protocols":[]}`, 1)},
		{"explicit empty ports", strings.Replace(intentFixture, `"match":{}`, `"match":{"destinationPorts":[]}`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := AnalyzeIntentSnapshot("tenant", intentSnapshot([]byte(tc.content)))
			if err == nil || !reflect.DeepEqual(got, domain.IntentAnalysis{}) {
				t.Fatalf("expected rejection, got %#v, %v", got, err)
			}
		})
	}
}

func TestAnalyzeIntentSnapshotBoundedAndByteDistinct(t *testing.T) {
	// Each rule consumes a fixed small number of JSON tokens; deriving the
	// count keeps this test on the token bound rather than the byte bound.
	rule := `{"id":"r","order":1,"match":{},"action":{"kind":"block"}},`
	const tokensPerRule = 13
	many := `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[` +
		strings.Repeat(rule, MaxIntentJSONTokens/tokensPerRule+16) + `{"id":"r","order":1,"match":{},"action":{"kind":"block"}}]}`
	if len(many) > MaxIntentSnapshotBytes {
		t.Fatal("test must exercise token bound before byte bound")
	}
	got, err := AnalyzeIntentSnapshot("tenant", intentSnapshot([]byte(many)))
	if err == nil || !strings.Contains(err.Error(), "token limit") || !reflect.DeepEqual(got, domain.IntentAnalysis{}) {
		t.Fatalf("token bound: %#v, %v", got, err)
	}
	compact := new(bytes.Buffer)
	if err := json.Compact(compact, []byte(intentFixture)); err != nil {
		t.Fatal(err)
	}
	a, err := AnalyzeIntentSnapshot("tenant", intentSnapshot([]byte(intentFixture)))
	if err != nil {
		t.Fatal(err)
	}
	b, err := AnalyzeIntentSnapshot("tenant", intentSnapshot([]byte(compact.String())))
	if err != nil || !reflect.DeepEqual(a.Resolved, b.Resolved) || a.Input.Digest == b.Input.Digest {
		t.Fatalf("equivalent distinct bytes incorrectly bound: %#v, %v", b, err)
	}
	var document map[string]any
	if err := json.Unmarshal([]byte(intentFixture), &document); err != nil {
		t.Fatal(err)
	}
	rules := document["rules"].([]any)
	rules[0], rules[1] = rules[1], rules[0]
	groups := document["addressGroups"].([]any)
	groups[0], groups[1] = groups[1], groups[0]
	shuffled, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	shuffledResult, err := AnalyzeIntentSnapshot("tenant", intentSnapshot(shuffled))
	if err != nil || !reflect.DeepEqual(a.Resolved, shuffledResult.Resolved) || a.Input.Digest == shuffledResult.Input.Digest {
		t.Fatalf("reordering changed policy or lost byte identity: %#v, %v", shuffledResult, err)
	}
}

func TestIntentJSONUnicodeEscapes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input string
		valid bool
	}{
		{"paired surrogate", `{"x":"\ud83d\ude00"}`, true},
		{"literal backslash", `{"x":"\\ud800"}`, true},
		{"high surrogate alone", `{"x":"\ud800"}`, false},
		{"low surrogate alone", `{"x":"\ude00"}`, false},
		{"reversed pair", `{"x":"\ude00\ud83d"}`, false},
		{"high followed by non-low", `{"x":"\ud800\u0041"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validJSONStringUnicode([]byte(tc.input)); got != tc.valid {
				t.Fatalf("valid=%t, want %t", got, tc.valid)
			}
		})
	}
}

func TestIntentAnalysisDeterministicAcrossProcesses(t *testing.T) {
	if os.Getenv("SWITCHYARD_INTENT_TEST_CHILD") == "1" {
		got, err := AnalyzeIntentSnapshot("tenant", intentSnapshot([]byte(intentFixture)))
		if err != nil {
			os.Exit(2)
		}
		data, err := json.Marshal(got)
		if err != nil {
			os.Exit(3)
		}
		fmt.Print(string(data))
		os.Exit(0)
	}
	want, err := AnalyzeIntentSnapshot("tenant", intentSnapshot([]byte(intentFixture)))
	if err != nil {
		t.Fatal(err)
	}
	wantBytes, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		cmd := exec.Command(os.Args[0], "-test.run=^TestIntentAnalysisDeterministicAcrossProcesses$")
		cmd.Env = append(os.Environ(), "SWITCHYARD_INTENT_TEST_CHILD=1")
		output, err := cmd.Output()
		if err != nil || string(output) != string(wantBytes) {
			t.Fatalf("process result differs: %q, %v", output, err)
		}
	}
}

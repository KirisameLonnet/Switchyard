package main

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

const evaluationFixture = `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"route","egress":"default"},"rules":[{"id":"first","order":10,"match":{"sources":["192.0.2.0/24"],"protocols":[6]},"action":{"kind":"route","egress":"primary","alternatives":["backup"]}},{"id":"second","order":20,"match":{"destinations":["198.51.100.0/24"]},"action":{"kind":"block"}}],"addressGroups":[]}`

func evaluationArgs(path string) []string {
	return []string{"evaluate", "--tenant", "tenant", "--version", "v1", "--file", path, "--src", "192.0.2.1", "--dst", "198.51.100.1", "--protocol", "6", "--port", "443"}
}

func evaluateForTest(t *testing.T, args []string) evaluationResult {
	t.Helper()
	var out bytes.Buffer
	if err := run(args, &out); err != nil {
		t.Fatal(err)
	}
	var result evaluationResult
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Installable || result.Mode != "offline-policy-evaluation" || result.TenantID != "tenant" || result.Snapshot.Version != "v1" || len(result.Snapshot.Digest) != 64 {
		t.Fatalf("missing evaluation boundary: %#v", result)
	}
	return result
}

func TestEvaluateOrderedRulesAndExplicitAvailability(t *testing.T) {
	path := fileWith(t, evaluationFixture)
	for _, tc := range []struct {
		name, status, reason, egress, unknown string
		states, tried                         []string
	}{
		{"primary", "routed", "routed", "primary", "", []string{"--available", "primary", "--available", "backup"}, []string{"primary"}},
		{"backup", "routed", "routed", "backup", "", []string{"--unavailable", "primary", "--available", "backup"}, []string{"primary", "backup"}},
		{"all unavailable", "blocked", "egress-unavailable", "", "", []string{"--unavailable", "primary", "--unavailable", "backup"}, []string{"primary", "backup"}},
		{"primary unknown", "unknown", "egress-availability-unknown", "", "primary", []string{"--available", "backup"}, []string{"primary"}},
		{"backup unknown", "unknown", "egress-availability-unknown", "", "backup", []string{"--unavailable", "primary"}, []string{"primary", "backup"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluateForTest(t, append(evaluationArgs(path), tc.states...))
			if got.Status != tc.status || got.Reason != tc.reason || got.Egress != tc.egress || got.UnknownEgress != tc.unknown || got.RuleID != "first" || got.Default == nil || *got.Default || !reflect.DeepEqual(got.Tried, tc.tried) {
				t.Fatalf("wrong result: %#v", got)
			}
		})
	}
}

func TestEvaluateDefaultBlockAndUnknownConditions(t *testing.T) {
	path := fileWith(t, evaluationFixture)
	base := evaluationArgs(path)
	// Match neither source nor destination: default applies, never an implicit direct route.
	base[8], base[10] = "203.0.113.1", "203.0.113.2"
	got := evaluateForTest(t, append(append([]string(nil), base...), "--available", "default"))
	if got.Status != "routed" || got.Egress != "default" || got.Default == nil || !*got.Default || got.RuleID != "" {
		t.Fatalf("default: %#v", got)
	}
	got = evaluateForTest(t, base)
	if got.Status != "unknown" || got.UnknownEgress != "default" || got.Default == nil || !*got.Default {
		t.Fatalf("unknown default: %#v", got)
	}
	// The first rule definitely misses, so the next rule blocks.
	base[10] = "198.51.100.1"
	got = evaluateForTest(t, base)
	if got.Status != "blocked" || got.RuleID != "second" || got.Default == nil || *got.Default || len(got.Tried) != 0 {
		t.Fatalf("second rule: %#v", got)
	}
	// The first rule may match when protocol is absent; it cannot be skipped.
	base = evaluationArgs(path)[:11]
	got = evaluateForTest(t, base)
	if got.Status != "unknown" || got.Reason != "match-or-flow-indeterminate" || got.Default != nil || len(got.Tried) != 0 {
		t.Fatalf("missing protocol: %#v", got)
	}
}

func TestEvaluateRejectsInvalidInput(t *testing.T) {
	path := fileWith(t, evaluationFixture)
	invalid := fileWith(t, strings.Replace(evaluationFixture, `"tenantId":"tenant"`, `"unknown":"secret","tenantId":"tenant"`, 1))
	oversized := fileWith(t, strings.Repeat("x", 1<<20+1))
	crossTenant := evaluationArgs(path)
	crossTenant[2] = "other"
	tooMany := evaluationArgs(path)
	for i := 0; i <= maxEgressStates; i++ {
		tooMany = append(tooMany, "--available", "target-"+strconv.Itoa(i))
	}
	cases := [][]string{
		crossTenant,
		evaluationArgs(invalid), evaluationArgs(oversized), tooMany,
		append(evaluationArgs(path), "--available", "primary", "--unavailable", "primary"),
		append(evaluationArgs(path), "--available", "primary", "--available", "primary"),
		append(evaluationArgs(path), "--tenant", "tenant"),
		append(evaluationArgs(path), "--unexpected", "secret"),
		{"evaluate", "--tenant", "tenant", "--version", "v1", "--file", path, "--src", "::ffff:192.0.2.1", "--dst", "192.0.2.1"},
		{"evaluate", "--tenant", "tenant", "--version", "v1", "--file", path, "--src", "192.0.2.1", "--dst", "2001:db8::1"},
		{"evaluate", "--tenant", "tenant", "--version", "v1", "--file", path, "--src", "192.0.2.1", "--dst", "192.0.2.2", "--port", "80"},
		{"evaluate", "--tenant", "tenant", "--version", "v1", "--file", path, "--src", "192.0.2.1", "--dst", "192.0.2.2", "--protocol", "256"},
	}
	for _, args := range cases {
		var output bytes.Buffer
		err := run(args, &output)
		if err == nil || output.Len() != 0 || strings.Contains(err.Error(), path) || strings.Contains(err.Error(), "secret") {
			t.Fatalf("invalid input not rejected safely: %v, %q", err, output.String())
		}
	}
}

func TestGoRunEvaluate(t *testing.T) {
	path := fileWith(t, evaluationFixture)
	args := append(evaluationArgs(path), "--unavailable", "primary", "--available", "backup")
	cmd := exec.Command("go", append([]string{"run", "."}, args...)...)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var got evaluationResult
	if err := json.Unmarshal(out, &got); err != nil || got.Status != "routed" || got.Egress != "backup" || got.Installable {
		t.Fatalf("go run: %#v, %v", got, err)
	}
}

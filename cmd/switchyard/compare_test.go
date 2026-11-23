package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"switchyard/internal/compiler"
)

func compareArgs(base, candidate string) []string {
	return []string{"compare", "--tenant", "tenant", "--baseline-version", "v1", "--baseline-file", base, "--candidate-version", "v2", "--candidate-file", candidate, "--src", "192.0.2.1", "--dst", "198.51.100.1", "--protocol", "6", "--port", "443"}
}

func compareForTest(t *testing.T, args []string) (comparison, []byte) {
	t.Helper()
	var out bytes.Buffer
	if err := run(args, &out); err != nil {
		t.Fatal(err)
	}
	var got comparison
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Mode != "offline-single-flow-comparison" || got.Installable || got.Baseline.TenantID != "tenant" || got.Candidate.TenantID != "tenant" {
		t.Fatalf("missing boundary: %#v", got)
	}
	return got, out.Bytes()
}

func TestCompareRuleOrderAndSameOutcome(t *testing.T) {
	base := fileWith(t, evaluationFixture)
	reordered := strings.Replace(strings.Replace(evaluationFixture, `"order":10`, `"order":30`, 1), `"order":20`, `"order":10`, 1)
	candidate := fileWith(t, reordered)
	args := append(compareArgs(base, candidate), "--available", "primary")
	got, first := compareForTest(t, args)
	if got.Match != "different" || got.Outcome != "different" || got.Baseline.RuleID != "first" || got.Candidate.RuleID != "second" || got.Baseline.Status != "routed" || got.Candidate.Status != "blocked" {
		t.Fatalf("reorder: %#v", got)
	}
	digest := sha256.Sum256([]byte(reordered))
	if got.Baseline.Snapshot.Version != "v1" || got.Candidate.Snapshot.Version != "v2" || got.Candidate.Snapshot.Digest != hex.EncodeToString(digest[:]) || got.Baseline.Snapshot.Digest == got.Candidate.Snapshot.Digest {
		t.Fatalf("snapshot binding: %#v", got)
	}
	_, second := compareForTest(t, args)
	if !bytes.Equal(first, second) {
		t.Fatal("non-deterministic comparison")
	}
	_, first = compareForTest(t, append(compareArgs(base, candidate), "--available", "backup", "--available", "primary"))
	_, second = compareForTest(t, append(compareArgs(base, candidate), "--available", "primary", "--available", "backup"))
	if !bytes.Equal(first, second) {
		t.Fatal("availability input order changed output")
	}
	got, _ = compareForTest(t, compareArgs(base, candidate))
	if got.Match != "different" || got.Outcome != "unknown" || got.Baseline.Status != "unknown" || got.Candidate.Status != "blocked" {
		t.Fatalf("one unknown side: %#v", got)
	}
	// Both rules now block: the selected rule changes, but the action does not.
	blockedBase := fileWith(t, strings.Replace(evaluationFixture, `{"kind":"route","egress":"primary","alternatives":["backup"]}`, `{"kind":"block"}`, 1))
	blockedCandidate := fileWith(t, strings.Replace(reordered, `{"kind":"route","egress":"primary","alternatives":["backup"]}`, `{"kind":"block"}`, 1))
	got, _ = compareForTest(t, compareArgs(blockedBase, blockedCandidate))
	if got.Match != "different" || got.Outcome != "same" || got.Baseline.RuleID != "first" || got.Candidate.RuleID != "second" {
		t.Fatalf("equal outcome: %#v", got)
	}
}

func TestCompareDefaultAndUnknown(t *testing.T) {
	base := fileWith(t, evaluationFixture)
	args := compareArgs(base, base)
	args[12], args[14] = "203.0.113.1", "203.0.113.2"
	got, _ := compareForTest(t, args)
	if got.Match != "same" || got.Outcome != "unknown" || got.Baseline.Status != "unknown" || got.Baseline.Default == nil || !*got.Baseline.Default {
		t.Fatalf("default unknown egress: %#v", got)
	}
	got, _ = compareForTest(t, append(args, "--available", "default"))
	if got.Match != "same" || got.Outcome != "same" || got.Baseline.Egress != "default" {
		t.Fatalf("default route: %#v", got)
	}
	// No protocol: the first rule may match, so no match or outcome may be asserted.
	got, _ = compareForTest(t, compareArgs(base, base)[:15])
	if got.Match != "unknown" || got.Outcome != "unknown" || got.Baseline.Reason != "match-or-flow-indeterminate" {
		t.Fatalf("unknown match: %#v", got)
	}
}

func TestCompareExplicitBlockAndUnavailableEgressDiffer(t *testing.T) {
	base := fileWith(t, evaluationFixture)
	blocked := fileWith(t, strings.Replace(evaluationFixture, `{"kind":"route","egress":"primary","alternatives":["backup"]}`, `{"kind":"block"}`, 1))
	got, _ := compareForTest(t, append(compareArgs(base, blocked), "--unavailable", "primary", "--unavailable", "backup"))
	if got.Match != "same" || got.Outcome != "different" || got.Baseline.Status != "blocked" || got.Candidate.Status != "blocked" || got.Baseline.Reason != "egress-unavailable" || got.Candidate.Reason != "blocked" {
		t.Fatalf("block causes differ: %#v", got)
	}
	if !strings.Contains(got.Notice, "not rule definitions or identity") || !strings.Contains(got.Notice, "explicit block differs from unavailable egress") {
		t.Fatalf("comparison semantics absent: %q", got.Notice)
	}
}

func TestCompareRejectsEitherInvalidSideWithoutOutput(t *testing.T) {
	base := fileWith(t, evaluationFixture)
	otherTenant := fileWith(t, strings.Replace(evaluationFixture, `"tenantId":"tenant"`, `"tenantId":"other"`, 1))
	invalid := fileWith(t, strings.Replace(evaluationFixture, `"tenantId":"tenant"`, `"secret":"credential","tenantId":"tenant"`, 1))
	large := fileWith(t, strings.Repeat("x", compiler.MaxIntentSnapshotBytes+1))
	for _, pair := range [][2]string{{base, otherTenant}, {otherTenant, base}, {base, invalid}, {invalid, base}, {base, large}, {large, base}} {
		var out bytes.Buffer
		err := run(compareArgs(pair[0], pair[1]), &out)
		if err == nil || out.Len() != 0 || strings.Contains(err.Error(), "credential") || strings.Contains(err.Error(), pair[0]) || strings.Contains(err.Error(), pair[1]) {
			t.Fatalf("invalid side: %v, %q", err, out.String())
		}
	}
	for _, args := range [][]string{
		append(compareArgs(base, base), "--tenant", "tenant"),
		append(compareArgs(base, base), "--available", "primary", "--unavailable", "primary"),
		append(compareArgs(base, base), "--unexpected", "credential"),
	} {
		var out bytes.Buffer
		if err := run(args, &out); err == nil || out.Len() != 0 {
			t.Fatalf("invalid args accepted: %v, %q", err, out.String())
		}
	}
}

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"switchyard/internal/compiler"
)

const fixture = `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"rules":[{"id":"first","order":1,"match":{"sources":["192.0.2.1/24","192.0.2.0/24"],"sourceGroups":[{"tenantId":"tenant","groupId":"g"}]},"action":{"kind":"block"}},{"id":"later","order":2,"match":{},"action":{"kind":"block"}}],"addressGroups":[{"tenantId":"tenant","id":"g","members":[{"id":"leaf","prefix":"198.51.100.1"}]}]}`

func fileWith(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "intent.json")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func args(path string) []string {
	return []string{"analyze", "--tenant", "tenant", "--version", "v1", "--file", path}
}

func TestAnalyzePreservesSourcesAndDiagnostics(t *testing.T) {
	path := fileWith(t, fixture)
	var out bytes.Buffer
	if err := run(args(path), &out); err != nil {
		t.Fatal(err)
	}
	var got result
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Mode != "offline-intent-analysis" || got.Installable || got.TenantID != "tenant" || got.Snapshot.Version != "v1" || len(got.Snapshot.Digest) != 64 || len(got.Rules) != 2 {
		t.Fatalf("incorrect output: %#v", got)
	}
	if len(got.Diagnostics) != 1 || got.Diagnostics[0].RuleID != "first" || got.Diagnostics[0].Code != "duplicate-match-value" || !reflect.DeepEqual(got.Diagnostics[0].Locations, []location{{"match.sources", 0}, {"match.sources", 1}}) {
		t.Fatalf("incorrect diagnostics: %#v", got.Diagnostics)
	}
	if len(got.Rules[0].Sources) != 2 || !got.Rules[0].Sources[0].Direct || got.Rules[0].Sources[1].GroupPaths[0][0] != (step{"g", "leaf"}) {
		t.Fatalf("missing provenance: %#v", got.Rules)
	}
	var again bytes.Buffer
	if err := run(args(path), &again); err != nil || !bytes.Equal(out.Bytes(), again.Bytes()) {
		t.Fatalf("nondeterministic output: %v", err)
	}
}

func TestAnalyzeRejectsInvalidInputsWithoutOutput(t *testing.T) {
	path := fileWith(t, fixture)
	unknown := fileWith(t, strings.Replace(fixture, `"tenantId":"tenant"`, `"unknownSecret":"credential","tenantId":"tenant"`, 1))
	tooLarge := fileWith(t, strings.Repeat("x", compiler.MaxIntentSnapshotBytes+1))
	cases := [][]string{
		nil, {"unknown"}, {"analyze", "--tenant", "tenant", "--file", path},
		{"analyze", "--tenant", "other", "--version", "v1", "--file", path},
		{"analyze", "--tenant", "tenant", "--version", "v1", "--file", unknown},
		{"analyze", "--tenant", "tenant", "--version", "v1", "--file", tooLarge},
		{"analyze", "--tenant", "tenant", "--version", "v1", "--file", path, "extra"},
		{"analyze", "--tenant", "tenant", "--version", "v1", "--file", filepath.Dir(path)},
	}
	for _, c := range cases {
		var out bytes.Buffer
		err := run(c, &out)
		if err == nil || out.Len() != 0 {
			t.Fatalf("expected error without output: %v, %q", err, out.String())
		}
		if strings.Contains(err.Error(), "credential") || strings.Contains(err.Error(), path) {
			t.Fatal("error exposed sensitive input or file path")
		}
	}
}

func TestGoRunOfflineAnalysis(t *testing.T) {
	path := fileWith(t, fixture)
	command := exec.Command("go", append([]string{"run", "."}, args(path)...)...)
	output, err := command.Output()
	if err != nil {
		t.Fatalf("go run failed: %v", err)
	}
	var got result
	if err := json.Unmarshal(output, &got); err != nil || got.Installable || got.TenantID != "tenant" || len(got.Rules) != 2 {
		t.Fatalf("invalid command output: %#v, %v", got, err)
	}
}

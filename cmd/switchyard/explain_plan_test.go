package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func TestExplainNativeBlockPlan(t *testing.T) {
	files := compileFixtureFiles()
	files["intent"] = strings.Replace(files["intent"], `"rules":[]`,
		`"rules":[{"id":"selected-block","order":10,"match":{"destinations":["203.0.113.0/24"]},"action":{"kind":"block"}}]`, 1)
	raw, err := runCompileFixture(t, files)
	var plan compiler.LinuxBlockCompilation
	if err != nil || json.Unmarshal(raw, &plan) != nil {
		t.Fatalf("could not compile the actual block program: %v", err)
	}
	path := filepath.Join(t.TempDir(), "plan.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"explain-plan", "--tenant", "tenant-a", "--plan", path, "--plan-hash", plan.PlanHash,
		"--node", "node-1", "--namespace", "namespace-1", "--interface", "eth0", "--subject", "role-a",
		"--src", "10.0.0.8", "--dst", "203.0.113.1", "--protocol", "6", "--port", "443"}
	var out bytes.Buffer
	var got compiler.CompiledTrafficExplanation
	if err := run(args, &out); err != nil || json.Unmarshal(out.Bytes(), &got) != nil ||
		got.PlanHash != plan.PlanHash || got.Default || got.RuleID != "selected-block" ||
		got.Disposition != domain.ActionBlock || got.Route != nil || got.Path != nil ||
		got.AddressSources == nil || got.DomainAttribution != "unknown" ||
		len(got.NativeRules) != 1 || got.NativeRules[0].Chain != "tenant_a" || got.NativeRules[0].RuleIndex != 1 {
		t.Fatalf("unexpected explanation: %v %s", err, out.Bytes())
	}
	for _, bad := range [][2]string{
		{"--src", "10.1.0.8"}, {"--subject", "other"}, {"--interface", "eth1"},
		{"--plan-hash", strings.Repeat("0", 64)}, {"--tenant", "tenant-b"},
		{"--protocol", "1"},
	} {
		input := slices.Clone(args)
		input[slices.Index(input, bad[0])+1] = bad[1]
		out.Reset()
		if err := run(input, &out); err == nil || out.Len() != 0 {
			t.Fatalf("unproven or invalid %s produced an explanation", bad[0])
		}
	}
	tampered := bytes.Replace(raw, []byte("selected-block"), []byte("tampered-block"), 1)
	if bytes.Equal(tampered, raw) {
		t.Fatal("compiled rule missing from fixture")
	}
	if err := os.WriteFile(path, tampered, 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run(args, &out); err == nil || out.Len() != 0 {
		t.Fatal("modified artifact produced an explanation for the original PlanHash")
	}
}

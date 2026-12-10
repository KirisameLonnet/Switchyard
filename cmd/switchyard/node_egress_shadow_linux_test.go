//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"switchyard/internal/domain"
	"switchyard/internal/platform/shadowmode"
)

func writeShadowConfig(t *testing.T, config map[string]any) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "shadow.json")
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func shadowConfig(class map[string]any) map[string]any {
	return map[string]any{
		"scope":       map[string]any{"tenantId": "tenant", "nodeId": "dorm", "namespaceId": "root"},
		"authorityId": "authority", "epoch": "epoch-1", "generation": 1,
		"classes": []any{class},
	}
}

func shadowClass() map[string]any {
	return map[string]any{"device": "lan", "kind": "list-group", "name": "company",
		"source": "10.20.0.55", "destination": "198.18.20.20", "candidate": "egress-b", "table": 203}
}

// The command must refuse an unusable class before it reads anything, so a
// malformed plan cannot drive native lookups.
func TestNodeEgressShadowRefusesUnusableClasses(t *testing.T) {
	for name, class := range map[string]map[string]any{
		"empty class":        {},
		"hostname source":    {"device": "lan", "kind": "list-group", "name": "x", "source": "lan.example", "destination": "198.18.20.20", "candidate": "b"},
		"unknown class kind": {"device": "lan", "kind": "site", "name": "x", "source": "10.20.0.55", "destination": "198.18.20.20", "candidate": "b"},
	} {
		t.Run(name, func(t *testing.T) {
			defer shadowmode.ResetForTest()
			path := writeShadowConfig(t, shadowConfig(class))
			err := runNodeEgressShadow([]string{"--config", path}, &bytes.Buffer{})
			if err == nil {
				t.Fatal("an unusable shadow class was accepted")
			}
		})
	}
}

// Entering shadow mode must happen before any read, and a refused class must
// still leave the process unable to write.
func TestNodeEgressShadowEntersShadowModeBeforeReading(t *testing.T) {
	shadowmode.ResetForTest()
	defer shadowmode.ResetForTest()
	path := writeShadowConfig(t, shadowConfig(map[string]any{"device": ""}))
	if err := runNodeEgressShadow([]string{"--config", path}, &bytes.Buffer{}); err == nil {
		t.Fatal("an unusable shadow class was accepted")
	}
	if shadowmode.Load() != domain.ShadowModeShadow || shadowmode.Write() == nil {
		t.Fatal("a failed shadow round left the process able to write")
	}
}

// A device that cannot be resolved to a published egress is an unknown, never a
// match, so the report must list it as a divergence.
func TestNodeEgressShadowReportsAnUnnameableEgressAsUnknown(t *testing.T) {
	shadowmode.ResetForTest()
	defer shadowmode.ResetForTest()
	reportPath := filepath.Join(t.TempDir(), "report.json")
	config := shadowConfig(map[string]any{"device": "swy-shadow-missing", "kind": "default",
		"name": "default", "source": "10.20.0.55", "destination": "198.18.20.20", "candidate": "egress-b"})
	config["report"] = reportPath
	if err := runNodeEgressShadow([]string{"--config", writeShadowConfig(t, config)}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	var report domain.ShadowReport
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Matches) != 0 || len(report.Divergences) != 1 ||
		report.Divergences[0].Kind != domain.ShadowDivergenceUnknown {
		t.Fatalf("an unproven egress was not reported unknown: %+v", report.Divergences)
	}
	if !strings.Contains(report.Divergences[0].Reason, "egress observation") {
		t.Fatalf("the reason did not name the failed read: %q", report.Divergences[0].Reason)
	}
}

// A missing device is refused by name and the report is never written, so a
// half-measured run cannot be mistaken for a completed comparison.
func TestNodeEgressShadowRefusesAMalformedConfig(t *testing.T) {
	defer shadowmode.ResetForTest()
	path := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(path, []byte(`{"scope":{"tenantId":"t"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runNodeEgressShadow([]string{"--config", path}, &bytes.Buffer{}); err == nil {
		t.Fatal("an incomplete configuration was accepted")
	}
	if err := runNodeEgressShadow(nil, &bytes.Buffer{}); err == nil {
		t.Fatal("a missing configuration was accepted")
	}
}

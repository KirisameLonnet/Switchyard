package compiler

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func nativePlanFixture() (domain.SnapshotManifest, []domain.NativePlanStep) {
	digest := strings.Repeat("d", 64)
	return domain.SnapshotManifest{CompilerVersion: "compiler-v1", Snapshots: []domain.SnapshotRef{
		{Kind: domain.SnapshotIntent, Version: "intent-v1", Digest: digest},
		{Kind: domain.SnapshotInventory, Version: "inventory-v1", Digest: digest},
		{Kind: domain.SnapshotCapabilities, Version: "capabilities-v1", Digest: digest},
		{Kind: domain.SnapshotSources, Version: "sources-v1", Digest: digest},
	}}, []domain.NativePlanStep{
		{ID: "activate", NodeID: "ingress", Stage: domain.ActivateIngress, ArtifactDigest: digest, Prerequisites: []string{"protect", "egress", "return"}},
		{ID: "egress", NodeID: "egress-node", Stage: domain.PrepareEgress, ArtifactDigest: digest, Prerequisites: []string{"return"}},
		{ID: "protect", NodeID: "ingress", Stage: domain.ProtectIngress, ArtifactDigest: digest},
		{ID: "return", NodeID: "return-node", Stage: domain.PrepareReturn, ArtifactDigest: digest},
		{ID: "drain", NodeID: "ingress", Stage: domain.WaitForConnections, ArtifactDigest: digest, Prerequisites: []string{"activate"}},
		{ID: "cleanup", NodeID: "ingress", Stage: domain.CleanupOldResources, ArtifactDigest: digest, Prerequisites: []string{"drain"}},
	}
}

func TestNativePlanIdentity(t *testing.T) {
	manifest, steps := nativePlanFixture()
	base, err := BindNativePlan("tenant", manifest, []byte("canonical IR"), steps)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, step := range base.Steps {
		ids = append(ids, step.ID)
	}
	if !slices.Equal(ids, []string{"protect", "return", "egress", "activate", "drain", "cleanup"}) {
		t.Fatalf("unexpected dependency order: %v", ids)
	}
	if !reflect.DeepEqual(steps[0].Prerequisites, []string{"protect", "egress", "return"}) {
		t.Fatal("binding modified caller data")
	}
	slices.Reverse(steps)
	slices.Reverse(manifest.Snapshots)
	permuted, err := BindNativePlan("tenant", manifest, []byte("canonical IR"), steps)
	if err != nil || base.Hash != permuted.Hash || !bytes.Equal(base.Canonical, permuted.Canonical) {
		t.Fatal("same plan produced a different identity after reordering")
	}
	for _, tc := range []struct {
		name string
		edit func(*domain.SnapshotManifest, []domain.NativePlanStep)
	}{
		{"source version", func(inputs *domain.SnapshotManifest, _ []domain.NativePlanStep) {
			inputs.Snapshots[3].Version = "sources-v2"
		}},
		{"artifact", func(_ *domain.SnapshotManifest, steps []domain.NativePlanStep) {
			steps[0].ArtifactDigest = strings.Repeat("a", 64)
		}},
		{"dependency", func(_ *domain.SnapshotManifest, steps []domain.NativePlanStep) { steps[1].Prerequisites = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inputs, operations := nativePlanFixture()
			tc.edit(&inputs, operations)
			changed, err := BindNativePlan("tenant", inputs, []byte("canonical IR"), operations)
			if err != nil || changed.Hash == base.Hash {
				t.Fatalf("semantic change reused PlanHash: %v", err)
			}
		})
	}
	changed, err := BindNativePlan("tenant", manifest, []byte("other canonical IR"), steps)
	if err != nil || changed.Hash == base.Hash {
		t.Fatalf("IR change reused PlanHash: %v", err)
	}
}

func TestNativePlanRejectsUnusableDependencies(t *testing.T) {
	tests := []struct {
		name string
		edit func([]domain.NativePlanStep)
	}{
		{"missing reference", func(steps []domain.NativePlanStep) {
			steps[0].Prerequisites = append(steps[0].Prerequisites, "missing")
		}},
		{"duplicate reference", func(steps []domain.NativePlanStep) { steps[0].Prerequisites = append(steps[0].Prerequisites, "return") }},
		{"duplicate step", func(steps []domain.NativePlanStep) { steps[0].ID = steps[1].ID }},
		{"cycle", func(steps []domain.NativePlanStep) { steps[3].Prerequisites = []string{"egress"} }},
		{"backward phase", func(steps []domain.NativePlanStep) { steps[1].Prerequisites = []string{"activate"} }},
		{"missing ingress protection", func(steps []domain.NativePlanStep) { steps[0].Prerequisites = []string{"egress", "return"} }},
		{"missing drain", func(steps []domain.NativePlanStep) { steps[5].Prerequisites = []string{"activate"} }},
		{"unknown stage", func(steps []domain.NativePlanStep) { steps[2].Stage = "unknown" }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			manifest, steps := nativePlanFixture()
			tc.edit(steps)
			result, err := BindNativePlan("tenant", manifest, []byte("canonical IR"), steps)
			if !errors.Is(err, ErrInvalidPlan) || result.Hash != "" || len(result.Canonical) != 0 {
				t.Fatalf("invalid plan produced a seal or other error: %v", err)
			}
		})
	}
}

func TestNativePlanIdentityBetweenProcesses(t *testing.T) {
	const helperMode = "SWITCHYARD_PLAN_IDENTITY_HELPER"
	if os.Getenv(helperMode) == "1" {
		manifest, steps := nativePlanFixture()
		byID := make(map[string]domain.NativePlanStep)
		for _, operation := range steps {
			byID[operation.ID] = operation
		}
		steps = steps[:0]
		for _, operation := range byID {
			steps = append(steps, operation)
		}
		plan, err := BindNativePlan("tenant", manifest, []byte("canonical IR"), steps)
		if err != nil {
			t.Fatal(err)
		}
		os.Stdout.WriteString(plan.Hash)
		os.Stdout.Write(plan.Canonical)
		return
	}
	var previous []byte
	for i := 0; i < 5; i++ {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestNativePlanIdentityBetweenProcesses$")
		cmd.Env = append(os.Environ(), helperMode+"=1")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("plan subprocess failed: %v", err)
		}
		if previous != nil && !bytes.Equal(previous, out) {
			t.Fatal("sort permutation or a process change affected the canonical plan")
		}
		previous = out
	}
}

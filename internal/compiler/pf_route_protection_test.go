package compiler

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"switchyard/internal/domain"
)

func TestPFContinuationProtectionUsesOnlyChangedLocalSources(t *testing.T) {
	raw, hash := testMixedV3BindsOpenWrtTerminal(t, mixedApplianceFixtureOptions{
		pfOrigin: true, proposedPF: true, scopedSubject: true, direct: true,
	})
	release, err := verifyMixedRouteArtifactV2(raw, "tenant", hash)
	if err != nil || len(release.OPNsense) != 1 {
		t.Fatalf("load public mesh: %v", err)
	}
	legacy := *release.OPNsense[0].Native.Policy
	mesh := legacy.Program
	source := func(id, address string) domain.OPNsensePolicySource {
		out := mesh.Model.Sources[0]
		out.SubjectID, out.Source = id, netip.MustParsePrefix(address)
		return out
	}
	kept, removed, added := source("kept", "192.0.2.120/32"), source("removed", "192.0.2.121/32"), source("added", "192.0.2.122/32")
	makeLocal := func(sources ...domain.OPNsensePolicySource) domain.OPNsensePolicyProgram {
		model := mesh.Model
		model.Sources, model.Egresses = sources, nil
		local, err := CompileOPNsensePolicyProgram("tenant", domain.Policy{Default: &domain.Action{Kind: domain.ActionBlock}}, model)
		if err != nil {
			t.Fatal(err)
		}
		return local
	}
	previous, next := makeLocal(kept, removed), makeLocal(kept, added)
	proposed, err := ComposePFLocalProgram(mesh, &next)
	if err != nil {
		t.Fatal(err)
	}
	prep := legacy
	prep.Program = proposed
	prep.ContinuationProtection, err = BindPFContinuationProtection(mesh, &previous, &next)
	if err != nil {
		t.Fatal(err)
	}
	got, affected, err := PFContinuationProtectionPrograms(prep)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(affected.Model.Sources, []domain.OPNsensePolicySource{added, removed}) {
		t.Fatalf("state cleanup sources = %+v", affected.Model.Sources)
	}
	if !reflect.DeepEqual(got.Rules[:len(mesh.Rules)], mesh.Rules) {
		t.Fatal("an original mesh rule changed under protection")
	}
	block, err := OPNsensePolicyBlockingProgram(affected)
	if err != nil || len(block.Rules) == 0 {
		t.Fatalf("missing scoped protection rules: %v", err)
	}
	for _, rule := range block.Rules {
		if rule.Action != domain.ActionBlock || !isOPNsenseLocalRule(affected, rule) ||
			slices.ContainsFunc(mesh.Model.Sources, func(s domain.OPNsensePolicySource) bool { return s.Source.Overlaps(rule.Source) }) {
			t.Fatalf("block or state cleanup escaped changed local sources: %+v", rule)
		}
	}
	for _, tc := range []struct {
		name   string
		mutate func(*domain.PFContinuationProtection)
	}{
		{"mesh source in cleanup", func(input *domain.PFContinuationProtection) {
			local := makeLocal(mesh.Model.Sources[0], kept, removed)
			input.PreviousLocal = &local
		}},
		{"mesh source in cleanup on another interface", func(input *domain.PFContinuationProtection) {
			other := mesh.Model.Sources[0]
			other.InterfaceKey, other.Device = added.InterfaceKey, "another0"
			local := makeLocal(other, kept, removed)
			input.PreviousLocal = &local
		}},
		{"mesh rule removed", func(input *domain.PFContinuationProtection) {
			input.Mesh.Rules = slices.Clone(input.Mesh.Rules[1:])
		}},
		{"wrong protection digest", func(input *domain.PFContinuationProtection) {
			input.ProgramDigest = prep.NativeCandidateDigest
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			faulty, protection := prep, *prep.ContinuationProtection
			tc.mutate(&protection)
			faulty.ContinuationProtection = &protection
			if _, _, err := PFContinuationProtectionPrograms(faulty); !errors.Is(err, domain.ErrPFRetainedMeshChanged) {
				t.Fatalf("changed protection was accepted: %v", err)
			}
		})
	}

	fullBlock, err := OPNsensePolicyBlockingProgram(mesh)
	legacyProtection, legacyErr := OPNsensePolicyTransitionProtection(legacy)
	if err != nil || legacyErr != nil || !reflect.DeepEqual(legacyProtection, fullBlock) {
		t.Fatalf("legacy PF protection no longer blocks its complete program: %v %v", err, legacyErr)
	}
	shared := legacy
	shared.Program = proposed
	shared.MeshLocal = &domain.OPNsenseMeshLocalBaseline{Program: next}
	legacyProtection, err = OPNsensePolicyTransitionProtection(shared)
	if err != nil || !reflect.DeepEqual(legacyProtection.Rules, append(slices.Clone(next.Rules), fullBlock.Rules...)) {
		t.Fatalf("standalone local protection behavior changed: %v", err)
	}
}

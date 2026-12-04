package compiler

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"switchyard/internal/domain"
)

func TestPFContinuationProtectionUsesOnlyChangedLocalSources(t *testing.T) {
	raw, hash := testMixedV3BindsOpenWrtTerminal(t, mixedApplianceFixtureOptions{
		pfOrigin: true, proposedPF: true, scopedSubject: true, direct: true, enrolledPF: true,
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

	t.Run("withdrawal retains staged local rules without reviving mesh", func(t *testing.T) {
		nextPlan := release.OPNsense[0]
		nextPlan.Native.Policy = &prep
		prep.NativeCandidateDigest = policyDigest(RenderOPNsensePolicy(prep.Program))
		prep.TransitionGroupDigest = strings.Repeat("8", 64)
		scoped := PFContinuationProjection{SchemaVersion: PFContinuationProjectionVersion, Plan: nextPlan, LocalProgram: &next}
		operation, err := PFContinuationOperation(scoped, domain.ActivateIngress)
		if err != nil {
			t.Fatal(err)
		}
		digest := strings.Repeat("a", 64)
		scope := operation.Local.Identity("tenant").Scope
		assignment := domain.RouteStageAssignment{Scope: scope, Platform: "opnsense", AuthorityID: "authority", Epoch: "epoch",
			AuthorityGeneration: 1, Fence: 2, ExpectedRevision: 1, PredecessorDigest: digest, ProjectedArtifactDigest: digest,
			Release: domain.RouteStageRelease{ResourceID: "mesh-policy", WorkID: "work-" + digest, Revision: 1, InputGeneration: 1,
				PlanHash: hash, ArtifactDigest: policyDigest(raw)},
			PFContinuation: domain.PFRouteContinuation{InputGeneration: 2, PlanHash: digest, RetainedMeshDigest: digest,
				LocalRelease: domain.RouteStageRelease{ResourceID: domain.EnrolledPolicyTargetResourceID(scope),
					WorkID: "work-" + strings.Repeat("b", 64), Revision: 1, InputGeneration: 1, PlanHash: digest, ArtifactDigest: digest}}}
		activation := retainedActivation(t, assignment, operation, time.Now().UTC())
		withdrawal := legacy
		withdrawal.StagedLocal = OPNsenseMeshStagedLocal(prep, activation.Receipt)
		withdrawal.WithdrawFrom = &proposed
		withdrawal.TransitionGroupDigest = strings.Repeat("9", 64)
		withdrawal.Program, err = OPNsenseMeshWithdrawalProgram(proposed, mesh.Model.Sources)
		if err != nil {
			t.Fatal(err)
		}
		withdrawal.NativeCandidateDigest = policyDigest(RenderOPNsensePolicy(withdrawal.Program))
		if !ValidOPNsensePolicyPreparation(withdrawal) || !OPNsensePolicyWithdrawsMesh(withdrawal) {
			t.Fatal("local rules were mistaken for surviving cross-site ingress")
		}
		protect, err := OPNsensePolicyTransitionProtection(withdrawal)
		if err != nil {
			t.Fatal(err)
		}
		for _, rule := range protect.Rules {
			if isOPNsenseLocalRule(mesh, rule) && rule.Action != domain.ActionBlock {
				t.Fatalf("withdrawal recovery could reinstate a cross-site rule: %+v", rule)
			}
		}
		retained := slices.DeleteFunc(slices.Clone(protect.Rules), func(rule domain.OPNsensePolicyRule) bool {
			return !isOPNsenseLocalRule(next, rule)
		})
		if !reflect.DeepEqual(retained, next.Rules) || !reflect.DeepEqual(withdrawal.StagedLocal.Program, &next) ||
			withdrawal.StagedLocal.Proof.Verify(assignment, activation.Signer) != nil || withdrawal.MeshLocal != nil {
			t.Fatal("withdrawal did not retain the exact signed staged-local rules")
		}
	})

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

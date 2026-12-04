package compiler

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestMeshRetirementRequiresIngressProtectionAndExactCleanupStages(t *testing.T) {
	digest := strings.Repeat("a", 64)
	program := domain.LinuxRoutedProgram{
		NodeID: "relay", NamespaceID: "root", NFTVersion: "1.0.9", GuardNextHop: true, MeshRetirementOf: digest,
		Prerouting: domain.LinuxRouteChain{LeaseID: "pre", Table: "switchyard", Chain: "pre", BaseDigest: digest},
		Forwarding: domain.LinuxRouteChain{LeaseID: "fwd", Table: "switchyard", Chain: "fwd", BaseDigest: digest},
	}
	linux, err := lowerRetiringLinux([]domain.LinuxRoutedProgram{program})
	if err != nil || !linux[0].validMeshRetirement(MixedRouteReleaseCompilerV3) ||
		checkHostNativeProgram(linux[0].LinuxHostNativePlan, "tenant") != nil {
		t.Fatal("the neutral program must render and verify with an exact predecessor digest", err)
	}
	release := mixedRouteCompilationV2{SchemaVersion: MixedRoutePlanSchemaV3, IR: mixedRouteIR{MeshRetirement: 10}, Linux: linux,
		OPNsense: []OPNsenseStagedPlan{{Native: OPNsenseNativePlan{NodeID: "origin", NamespaceID: "root",
			Policy: &domain.OPNsensePolicyPreparation{Removal: &domain.OPNsensePolicyRemoval{}}}}},
		OpenWrt: []OpenWrtPolicyCapabilities{{Model: OpenWrtPolicyModel{NodeID: "terminal", NamespaceID: "root", RemovalOf: digest}}},
	}
	graph := make(mixedStageGraph)
	if err := graph.addMeshRetirement(release); err != nil {
		t.Fatal(err)
	}
	release.Steps, err = graph.steps(release)
	if err != nil || !validMixedV2Steps(release) {
		t.Fatal("the verifier must accept the complete retirement dependencies", err)
	}
	for i := range release.Steps {
		step := &release.Steps[i]
		if step.Stage == domain.ActivateIngress && step.NodeID == "relay" {
			step.Prerequisites = step.Prerequisites[:3]
		}
	}
	if validMixedV2Steps(release) {
		t.Fatal("the relay cannot clean up without the confirmed ingress hold")
	}
}

func TestPFRetirementRollbackKeepsLocalPolicyAndBlocksRemovedMesh(t *testing.T) {
	model, policy := opnsensePolicyFixture()
	before, err := CompileOPNsensePolicyProgram(model.TenantID, policy, model)
	if err != nil {
		t.Fatal(err)
	}
	mesh := before.Model.Sources[1]
	local, err := OPNsenseMeshWithdrawalProgram(before, []domain.OPNsensePolicySource{mesh})
	if err != nil {
		t.Fatal(err)
	}
	plan := domain.OPNsensePolicyPreparation{Program: local, WithdrawFrom: &before,
		MeshLocal: &domain.OPNsenseMeshLocalBaseline{Program: local}}
	if plan.Removal != nil || !OPNsensePolicyWithdrawsMesh(plan) {
		t.Fatal("retirement retaining local PF rules must keep its hold despite having no Removal record")
	}
	protected, err := OPNsensePolicyTransitionProtection(plan)
	if err != nil {
		t.Fatal(err)
	}
	var localIndex int
	for _, rule := range protected.Rules {
		if rule.SubjectID == mesh.SubjectID {
			if rule.Action == domain.ActionRoute || rule.Gateway != nil {
				t.Fatal("retirement rollback restored a withdrawn mesh route-to")
			}
		} else {
			if localIndex >= len(local.Rules) || !reflect.DeepEqual(rule, local.Rules[localIndex]) {
				t.Fatal("retirement protection changed a retained local rule")
			}
			localIndex++
		}
	}
	if localIndex != len(local.Rules) || !slices.ContainsFunc(protected.Rules, func(rule domain.OPNsensePolicyRule) bool {
		return rule.SubjectID == mesh.SubjectID && rule.Action == domain.ActionBlock
	}) {
		t.Fatal("retirement protection omitted retained local rules or the retired source block")
	}
}

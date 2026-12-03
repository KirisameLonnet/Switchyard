package compiler

import (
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

package compiler

import (
	"encoding/json"
	"slices"

	"switchyard/internal/domain"
)

// PrepareMixedMeshRetirementInputs freezes the neutral programs selected
// from the last confirmed installation. The caller pins those installations
// and the policy head when publishing this input generation.
func PrepareMixedMeshRetirementInputs(inputs domain.CompilationInputs, revision uint64, linux []LinuxStagedPlan,
	pf []OPNsensePolicyCapabilities, openWrt []OpenWrtPolicyCapabilities,
) (domain.CompilationInputs, error) {
	data, err := decodeMixedMeshCapabilities(inputs.Capabilities)
	if err != nil || revision == 0 || len(linux) == 0 || len(pf) != 1 || len(openWrt) == 0 {
		return domain.CompilationInputs{}, ErrInvalidPlan
	}
	data.Mesh, data.LinuxDNS = nil, nil
	data.PreparedPF, data.OpenWrt = pf, openWrt
	data.RetireRevision = revision
	data.RetiringLinux = make([]domain.LinuxRoutedProgram, 0, len(linux))
	for _, installed := range linux {
		if len(installed.MeshEgress) == 0 || installed.RetireMesh || installed.DNS != nil ||
			slices.ContainsFunc(installed.Program.Routes, func(route domain.LinuxRouteSelection) bool { return !route.MeshOwned }) {
			return domain.CompilationInputs{}, ErrInvalidPlan
		}
		prior := installed.Program
		data.RetiringLinux = append(data.RetiringLinux, domain.LinuxRoutedProgram{
			NodeID: prior.NodeID, NamespaceID: prior.NamespaceID, NFTVersion: prior.NFTVersion, GuardNextHop: prior.GuardNextHop,
			Prerouting: prior.Prerouting, Forwarding: prior.Forwarding,
			ManagedSources: []domain.LinuxForwardBlock{}, Routes: []domain.LinuxRouteSelection{},
			MeshRetirementOf: LinuxRoutedProgramDigest(prior),
		})
	}
	slices.SortFunc(data.RetiringLinux, func(a, b domain.LinuxRoutedProgram) int {
		return compareHostScopes(RouteScope{a.NodeID, a.NamespaceID}, RouteScope{b.NodeID, b.NamespaceID})
	})
	slices.SortFunc(data.OpenWrt, func(a, b OpenWrtPolicyCapabilities) int { return compareHostScopes(a.scope(), b.scope()) })
	content, err := json.Marshal(data)
	if err != nil {
		return domain.CompilationInputs{}, err
	}
	if digest := policyDigest(content); digest != inputs.Capabilities.Digest {
		inputs.Generation++
		inputs.Capabilities.Version, inputs.Capabilities.Digest, inputs.Capabilities.Content = "mesh-"+digest, digest, content
	}
	return inputs, nil
}

func MixedMeshRetirementRevision(capabilities domain.Snapshot) uint64 {
	data, _ := decodeMixedMeshCapabilities(capabilities)
	return data.RetireRevision
}

func lowerRetiringLinux(programs []domain.LinuxRoutedProgram) ([]LinuxStagedPlan, error) {
	var plans []LinuxStagedPlan
	for _, program := range programs {
		forwarding, prerouting, err := RenderLinuxHostRouteNFT(program)
		if err != nil {
			return nil, err
		}
		plans = append(plans, LinuxStagedPlan{RetireMesh: true, LinuxHostNativePlan: LinuxHostNativePlan{
			Program: program, ForwardingNFT: forwarding, PreroutingNFT: prerouting,
		}})
	}
	return plans, nil
}

func (graph mixedStageGraph) addMeshRetirement(release mixedRouteCompilationV2) error {
	retiring := release.IR.MeshRetirement != 0
	if retiring && (release.SchemaVersion != MixedRoutePlanSchemaV3 || len(release.IR.Mesh) != 0 ||
		len(release.IR.Policy.Policy.Rules) != 0 || len(release.Linux) == 0 ||
		len(release.OPNsense) != 1 || len(release.OpenWrt) == 0) {
		return ErrInvalidPlan
	}
	var origin RouteScope
	for _, plan := range release.OPNsense {
		removes := plan.Native.Policy != nil && plan.Native.Policy.Removal != nil
		if removes != retiring {
			return ErrInvalidPlan
		}
		if removes {
			origin = plan.Native.scope()
		}
	}
	add := func(scope RouteScope) {
		activate := mixedStageRef{scope, domain.ActivateIngress}
		graph.add(activate, mixedStageRef{origin, domain.ProtectIngress})
		graph.add(mixedStageRef{origin, domain.ActivateIngress}, activate)
	}
	for _, plan := range release.Linux {
		if plan.RetireMesh != retiring {
			return ErrInvalidPlan
		}
		if retiring {
			add(plan.scope())
		}
	}
	for _, plan := range release.OpenWrt {
		if (plan.Model.RemovalOf != "") != retiring {
			return ErrInvalidPlan
		}
		if retiring {
			add(plan.scope())
		}
	}
	return nil
}

func (plan LinuxStagedPlan) validMeshRetirement(version string) bool {
	return version == MixedRouteReleaseCompilerV3 && plan.RetireMesh && plan.Program.GuardNextHop &&
		validPathDigest(plan.Program.MeshRetirementOf) &&
		len(plan.Program.Routes)+len(plan.Program.ManagedSources)+len(plan.Program.UnavailableEgresses) == 0 &&
		len(plan.Paths)+len(plan.MeshReturn)+len(plan.MeshEgress)+len(plan.ReturnAttachments) == 0 &&
		plan.DNS == nil && plan.Return == nil
}

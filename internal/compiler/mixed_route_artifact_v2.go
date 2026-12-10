package compiler

import (
	"encoding/json"
	"slices"

	"switchyard/internal/domain"
)

func verifyMixedRouteArtifactV2(raw []byte, tenant, hash string) (mixedRouteCompilationV2, error) {
	var candidate, empty mixedRouteCompilationV2
	if len(raw) > maxPlanIRBytes || !validPathDigest(hash) || !decodeCanonicalArtifact(raw, &candidate) ||
		!validStagedReleaseVersion(candidate) ||
		candidate.IR.Policy.TenantID != tenant || candidate.IR.Policy.Policy.Default == nil ||
		candidate.IR.Policy.Policy.Default.Kind != domain.ActionBlock || !IsLinuxHostPlan(candidate.IR.LinuxPlanSchema) ||
		candidate.PlanHash != hash || len(candidate.Linux) == 0 && !candidate.nativeOnlyMesh() ||
		len(candidate.Linux)+len(candidate.OPNsense)+len(candidate.OpenWrt) > maxPlanSteps/len(mixedActivationStages) {
		return empty, ErrInvalidPlan
	}
	native := mixedRouteCompilation{IR: candidate.IR}
	for _, plan := range candidate.Linux {
		if candidate.SchemaVersion == LinuxDevicePolicyPlanSchema || candidate.SchemaVersion == LinuxDevicePolicySelectorPlanSchema {
			selectors := candidate.SchemaVersion == LinuxDevicePolicySelectorPlanSchema
			if plan.RetireMesh || !validLinuxDeviceStage(plan, selectors) || plan.Program.DevicePolicy.WithdrawalOf != "" && len(candidate.IR.Policy.Policy.Rules) != 0 {
				return empty, ErrInvalidPlan
			}
			continue
		}
		if len(plan.PrerequisiteScopes) != 0 || len(plan.ExistingSNAT) != 0 || !plan.validReturn(tenant, candidate.Steps) || !plan.validDNS(tenant) ||
			!plan.validMeshEgress(candidate.Inputs.CompilerVersion) || plan.Program.DevicePolicy != nil {
			return empty, ErrInvalidPlan
		}
		native.Linux = append(native.Linux, plan.LinuxHostNativePlan)
	}
	for _, plan := range candidate.OPNsense {
		if len(plan.Native.PrerequisiteScopes) != 0 {
			return empty, ErrInvalidPlan
		}
		if plan.Native.Policy == nil {
			if len(plan.PreparedPaths) != 0 {
				return empty, ErrInvalidPlan
			}
			native.OPNsense = append(native.OPNsense, plan.Native)
		}
	}
	if !validMixedV2Steps(candidate) || !validStagedOpenWrtPolicies(tenant, candidate.IR.Policy.Policy, candidate.IR.Mesh, candidate.OpenWrt) ||
		!separateStagedOpenWrtNodes(candidate) ||
		candidate.SchemaVersion != LinuxDevicePolicyPlanSchema && candidate.SchemaVersion != LinuxDevicePolicySelectorPlanSchema &&
			(checkStagedMixedNative(candidate, native, tenant) != nil || !validMeshStagePrograms(candidate.IR.Mesh, candidate.Linux, candidate.OpenWrt)) {
		return empty, ErrInvalidPlan
	}
	for _, plan := range candidate.OPNsense {
		if plan.Native.Policy == nil && !validMixedPFReturns(tenant, plan) {
			return empty, ErrInvalidPlan
		}
		if plan.Native.Policy != nil && (candidate.SchemaVersion != MixedRoutePlanSchemaV3 ||
			!validStagedPreparedPFPolicy(tenant, candidate.IR.Policy.Policy, candidate.IR.PFDNSConditions, candidate.IR.Mesh, plan) ||
			slices.ContainsFunc(candidate.Linux, func(linux LinuxStagedPlan) bool { return linux.scope().NodeID == plan.Native.NodeID })) {
			return empty, ErrInvalidPlan
		}
	}
	for _, pin := range candidate.IR.Mesh {
		if pin.PreparedPFOrigin.Valid() && !slices.ContainsFunc(candidate.OPNsense, func(plan OPNsenseStagedPlan) bool {
			return plan.Native.scope() == pin.Forward[0] && slices.Contains(plan.PreparedPaths, pin.PreparedPFOrigin)
		}) {
			return empty, ErrInvalidPlan
		}
	}
	if !validStagedMeshPFOrigins(candidate.IR.Mesh, candidate.OPNsense) ||
		!validMixedLinuxTransitWitnesses(candidate) || !validMixedReturnAttachments(tenant, candidate) {
		return empty, ErrInvalidPlan
	}
	ir, err := json.Marshal(candidate.IR)
	if err != nil {
		return empty, ErrInvalidPlan
	}
	identity, err := BindNativePlan(tenant, candidate.Inputs, ir, candidate.Steps)
	if err != nil || identity.Hash != hash || !sameNativeSteps(identity.Steps, candidate.Steps) {
		return empty, ErrInvalidPlan
	}
	return candidate, nil
}

func checkStagedMixedNative(candidate mixedRouteCompilationV2, native mixedRouteCompilation, tenant string) error {
	if len(candidate.Linux) == 0 && candidate.nativeOnlyMesh() {
		// Both appliance plans are checked against the pinned classes by
		// their own validators. There are no Linux or legacy PF witnesses.
		if len(native.Linux)+len(native.OPNsense) > 0 {
			return ErrInvalidPlan
		}
		return nil
	}
	if candidate.IR.MeshRetirement == 0 {
		return checkMixedRoutePlans(native, tenant)
	}
	for i, plan := range native.Linux {
		if i > 0 && compareHostScopes(native.Linux[i-1].scope(), plan.scope()) >= 0 || checkHostNativeProgram(plan, tenant) != nil {
			return ErrInvalidPlan
		}
	}
	return nil
}

func (r mixedRouteCompilationV2) nativeOnlyMesh() bool {
	if r.SchemaVersion != MixedRoutePlanSchemaV3 || len(r.OPNsense) == 0 || len(r.OpenWrt) == 0 {
		return false
	}
	if r.IR.MeshRetirement != 0 {
		return len(r.IR.Mesh) == 0
	}
	return directPreparedAppliancePaths(r.IR.Mesh)
}

// StagedPFDomainGroups returns the exact groups carried by verified PF
// preparations so the publishing transaction can recheck access to them.
func StagedPFDomainGroups(raw []byte, tenant, hash string) ([]domain.DNSDomainGroup, error) {
	release, err := verifyMixedRouteArtifactV2(raw, tenant, hash)
	if err != nil {
		return nil, err
	}
	var groups []domain.DNSDomainGroup
	for _, plan := range release.OPNsense {
		if plan.Native.Policy == nil || plan.Native.Policy.Program.DNS == nil {
			continue
		}
		for _, group := range plan.Native.Policy.Program.DNS.Groups {
			if !slices.ContainsFunc(groups, func(existing domain.DNSDomainGroup) bool { return existing.Version == group.Version }) {
				groups = append(groups, group)
			}
		}
	}
	return groups, nil
}

func validStagedReleaseVersion(candidate mixedRouteCompilationV2) bool {
	switch candidate.SchemaVersion {
	case MixedRoutePlanSchemaV2:
		return candidate.Inputs.CompilerVersion == MixedRouteReleaseCompilerV2 && len(candidate.IR.Mesh)+len(candidate.OpenWrt) == 0 && len(candidate.OPNsense) != 0
	case MixedRoutePlanSchemaV3:
		return candidate.Inputs.CompilerVersion == MixedRouteReleaseCompilerV3 &&
			(len(candidate.IR.Mesh) > 0 || candidate.IR.MeshRetirement != 0) && len(candidate.IR.Mesh) <= 16
	case LinuxDevicePolicyPlanSchema:
		return candidate.Inputs.CompilerVersion == LinuxDevicePolicyReleaseCompiler && len(candidate.Linux) == 1 &&
			len(candidate.OPNsense)+len(candidate.IR.Mesh)+len(candidate.OpenWrt) == 0
	case LinuxDevicePolicySelectorPlanSchema:
		return candidate.Inputs.CompilerVersion == LinuxDevicePolicySelectorReleaseCompiler && len(candidate.Linux) == 1 &&
			candidate.IR.LinuxPlanSchema == LinuxSelectorPlanSchema &&
			len(candidate.OPNsense)+len(candidate.IR.Mesh)+len(candidate.OpenWrt) == 0
	default:
		return false
	}
}

func validMixedV2Steps(release mixedRouteCompilationV2) bool {
	minimum := make(mixedStageGraph)
	if minimum.addMeshOrder(release.IR.Mesh, release.Linux, release.OpenWrt) != nil || minimum.addMeshRetirement(release) != nil {
		return false
	}
	localSteps, err := minimum.steps(release)
	if err != nil || len(release.Steps) != len(localSteps) {
		return false
	}
	expected := make(map[string]domain.NativePlanStep, len(localSteps))
	for _, step := range localSteps {
		expected[step.ID] = step
	}
	for _, step := range release.Steps {
		local, exists := expected[step.ID]
		if !exists || local.NodeID != step.NodeID || local.Stage != step.Stage || local.ArtifactDigest != step.ArtifactDigest {
			return false
		}
		for _, prerequisite := range local.Prerequisites {
			if !slices.Contains(step.Prerequisites, prerequisite) {
				return false
			}
		}
		for _, prerequisite := range step.Prerequisites {
			if slices.Contains(local.Prerequisites, prerequisite) {
				continue
			}
			remote, exists := expected[prerequisite]
			if !exists || local.NodeID == remote.NodeID || !validMixedRemoteStage(local.Stage, remote.Stage) {
				return false
			}
		}
	}
	return true
}

func validMixedRemoteStage(local, prerequisite domain.NativeStage) bool {
	switch local {
	case domain.PrepareReturn:
		return prerequisite == domain.PrepareReturn
	case domain.ActivateIngress:
		return prerequisite == domain.ProtectIngress || prerequisite == domain.ActivateIngress
	default:
		return false
	}
}

func validMixedPFReturns(tenant string, plan OPNsenseStagedPlan) bool {
	if len(plan.ReturnPaths) != len(plan.Native.Routes) {
		return false
	}
	for i, path := range plan.ReturnPaths {
		route := plan.Native.Routes[i]
		rule := route.Candidates[0].Evidence.Rule
		if path.RuleUUID != rule.UUID || path.ReplySource != rule.Destination || !path.Route.Valid() ||
			path.Route.Device != rule.Device || path.Route.Destination != rule.Source || path.State.NodeID != plan.Native.NodeID ||
			path.State.RoutingContextID != opnsenseRoutingContext || path.State.TenantID != tenant {
			return false
		}
		if path.MeshOrigin != nil {
			if !validPFMeshReturn(path, route) {
				return false
			}
			continue
		}
		if path.Peer.TenantID != tenant ||
			path.State.ID != path.Selection.StateID || path.Peer.ID != path.Selection.NextStateID || path.Selection.Kind != domain.ForwardSelected ||
			path.Selection.OutgoingInterfaceID != rule.Device {
			return false
		}
		for _, candidate := range route.Candidates {
			trace := candidate.Path.Return
			index := slices.Index(trace.Selections, path.Selection)
			if trace.Snapshot != path.Snapshot || path.State.Family != candidate.Path.Family || path.Peer.Family != candidate.Path.Family ||
				index < 0 || index+1 >= len(trace.StateIDs) || trace.StateIDs[index] != path.State.ID || trace.StateIDs[index+1] != path.Peer.ID {
				return false
			}
		}
	}
	return true
}

func validPFMeshReturn(path OPNsenseReturnPath, route OPNsensePlannedRoute) bool {
	origin := path.MeshOrigin
	if !origin.Valid() || origin.Return != path.Route || len(route.Candidates) != 1 ||
		origin.Rule != route.Candidates[0].Evidence || path.Selection != (domain.ForwardingSelection{}) ||
		path.Peer != (domain.ForwardingState{}) || path.State.IngressInterfaceID != origin.Rule.Rule.TargetGateway.Device {
		return false
	}
	candidate := route.Candidates[0]
	trace := candidate.Path.Return
	return trace.Snapshot == path.Snapshot && path.State.Family == candidate.Path.Family &&
		len(trace.StateIDs) > 0 && trace.StateIDs[len(trace.StateIDs)-1] == path.State.ID
}

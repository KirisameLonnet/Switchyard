package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"

	"switchyard/internal/domain"
)

const StagedRouteNodeArtifactSchema = "switchyard.staged-route-node-artifact.v2"

type StagedRouteScope struct {
	RouteScope
	Platform RoutePlatform `json:"platform"`
}

// StagedRouteNodeArtifact exposes one scope's native program and the global
// stage identities required to verify it against the authorized PlanHash.
type StagedRouteNodeArtifact struct {
	SchemaVersion string                     `json:"schemaVersion"`
	Inputs        domain.SnapshotManifest    `json:"inputs"`
	IRDigest      string                     `json:"irSha256"`
	Scopes        []StagedRouteScope         `json:"scopes"`
	Steps         []domain.NativePlanStep    `json:"steps"`
	Linux         *LinuxStagedPlan           `json:"linux,omitempty"`
	OPNsense      *OPNsenseStagedPlan        `json:"opnsense,omitempty"`
	OpenWrt       *OpenWrtPolicyCapabilities `json:"openWrt,omitempty"`
}

// StagedRouteStep names the independently verifiable scope and exact step.
// NodeID alone cannot distinguish multiple execution namespaces.
type StagedRouteStep struct {
	Scope StagedRouteScope
	Step  domain.NativePlanStep
}

type StagedRouteOperation struct {
	Local         StagedRouteStep
	Prerequisites []StagedRouteStep
}

// StagedRouteStepID names the journal slot of a stage for a configured scope.
// It is stable across releases and does not establish authorization.
func StagedRouteStepID(scope StagedRouteScope, stage domain.NativeStage) string {
	if !stage.IsRouteStage() || !validPlanID(scope.NodeID) || !validPlanID(scope.NamespaceID) ||
		!stagedRoutePlatform(scope.Platform) {
		return ""
	}
	return mixedStageID(scope.Platform, mixedStageRef{scope.RouteScope, stage})
}

func stagedRoutePlatform(platform RoutePlatform) bool {
	return platform == RoutePlatformLinux || platform == RoutePlatformOPNsense || platform == RoutePlatformOpenWrt
}

// StagedRouteReleaseSteps identifies the verified installation steps in their
// dependency order. The artifact owns the stage identity and scope.
func StagedRouteReleaseSteps(raw []byte, tenant, hash string) ([]StagedRouteStep, error) {
	release, err := verifyMixedRouteArtifactV2(raw, tenant, hash)
	if err != nil {
		return nil, err
	}
	index := make(map[string]StagedRouteScope, len(release.Steps))
	add := func(platform RoutePlatform, scope RouteScope) {
		mixed := StagedRouteScope{RouteScope: scope, Platform: platform}
		for _, stage := range []domain.NativeStage{domain.PrepareEgress, domain.PrepareReturn, domain.ProtectIngress, domain.ActivateIngress} {
			index[mixedStageID(platform, mixedStageRef{scope, stage})] = mixed
		}
	}
	for _, plan := range release.Linux {
		add(RoutePlatformLinux, plan.scope())
	}
	for _, plan := range release.OPNsense {
		add(RoutePlatformOPNsense, plan.Native.scope())
	}
	for _, plan := range release.OpenWrt {
		add(RoutePlatformOpenWrt, plan.scope())
	}
	steps := make([]StagedRouteStep, 0, len(release.Steps))
	for _, step := range release.Steps {
		scope, exists := index[step.ID]
		if !exists {
			return nil, ErrInvalidPlan
		}
		steps = append(steps, StagedRouteStep{Scope: scope, Step: step})
	}
	return steps, nil
}

// StagedRouteReleaseActivations identifies precisely the native scopes whose
// activation can contribute to the published Work status.
func StagedRouteReleaseActivations(raw []byte, tenant, hash string) ([]StagedRouteStep, error) {
	steps, err := StagedRouteReleaseSteps(raw, tenant, hash)
	if err != nil {
		return nil, err
	}
	steps = slices.DeleteFunc(steps, func(step StagedRouteStep) bool { return step.Step.Stage != domain.ActivateIngress })
	slices.SortFunc(steps, func(a, b StagedRouteStep) int { return compareHostScopes(a.Scope.RouteScope, b.Scope.RouteScope) })
	return steps, nil
}

// PublishedMeshDeviceRoutes returns the desired paths and the exact role
// identities whose native ingress rules this release withdraws. Older PF
// releases identify them by their tenant-reserved ingress subject IDs.
func PublishedMeshDeviceRoutes(raw []byte, tenant, hash string) ([]MeshPathPin, map[RouteScope][]string, error) {
	release, err := verifyMixedRouteArtifactV2(raw, tenant, hash)
	if err != nil {
		return nil, nil, err
	}
	if release.SchemaVersion != MixedRoutePlanSchemaV3 {
		return nil, nil, ErrInvalidPlan
	}
	return release.IR.Mesh, withdrawnMeshRoles(release.OPNsense), nil
}

func withdrawnMeshRoles(plans []OPNsenseStagedPlan) map[RouteScope][]string {
	withdrawn := make(map[RouteScope][]string)
	for _, plan := range plans {
		p := plan.Native.Policy
		if p == nil {
			continue
		}
		prior := p.WithdrawFrom
		if p.Removal != nil {
			prior = &p.Removal.Predecessor
		}
		if prior == nil {
			continue
		}
		scope := plan.Native.scope()
		for _, source := range prior.Model.Sources {
			if slices.Contains(p.Program.Model.Sources, source) ||
				p.MeshLocal != nil && slices.Contains(p.MeshLocal.Program.Model.Sources, source) ||
				slices.Contains(withdrawn[scope], source.SubjectID) {
				continue
			}
			withdrawn[scope] = append(withdrawn[scope], source.SubjectID)
		}
	}
	return withdrawn
}

func StagedWithdrawalProtectionSteps(raw []byte, tenant, hash string) ([]StagedRouteStep, error) {
	release, err := verifyMixedRouteArtifactV2(raw, tenant, hash)
	if err != nil {
		return nil, err
	}
	var protections []StagedRouteStep
	for _, plan := range release.OPNsense {
		if plan.Native.Policy == nil || plan.Native.Policy.WithdrawFrom == nil && plan.Native.Policy.Removal == nil {
			continue
		}
		scope := StagedRouteScope{RouteScope: plan.Native.scope(), Platform: RoutePlatformOPNsense}
		id := StagedRouteStepID(scope, domain.ProtectIngress)
		i := slices.IndexFunc(release.Steps, func(step domain.NativePlanStep) bool { return step.ID == id })
		if i < 0 {
			return nil, ErrInvalidPlan
		}
		protections = append(protections, StagedRouteStep{Scope: scope, Step: release.Steps[i]})
	}
	return protections, nil
}

// ProjectStagedRouteNodeArtifact checks the complete release before disclosing
// the program and stage proof for one requested scope.
func ProjectStagedRouteNodeArtifact(raw []byte, tenant string, scope StagedRouteScope, hash string) ([]byte, error) {
	release, err := verifyMixedRouteArtifactV2(raw, tenant, hash)
	if err != nil {
		return nil, err
	}
	ir, err := json.Marshal(release.IR)
	if err != nil {
		return nil, ErrInvalidPlan
	}
	sum := sha256.Sum256(ir)
	result := StagedRouteNodeArtifact{SchemaVersion: StagedRouteNodeArtifactSchema, Inputs: release.Inputs,
		IRDigest: hex.EncodeToString(sum[:]), Steps: release.Steps}
	for i := range release.Linux {
		plan := &release.Linux[i]
		local := StagedRouteScope{RouteScope: plan.scope(), Platform: RoutePlatformLinux}
		result.Scopes = append(result.Scopes, local)
		if local == scope {
			result.Linux = plan
		}
	}
	for i := range release.OPNsense {
		plan := &release.OPNsense[i]
		local := StagedRouteScope{RouteScope: plan.Native.scope(), Platform: RoutePlatformOPNsense}
		result.Scopes = append(result.Scopes, local)
		if local == scope {
			result.OPNsense = plan
		}
	}
	for i := range release.OpenWrt {
		plan := &release.OpenWrt[i]
		local := StagedRouteScope{RouteScope: plan.scope(), Platform: RoutePlatformOpenWrt}
		result.Scopes = append(result.Scopes, local)
		if local == scope {
			result.OpenWrt = plan
		}
	}
	if result.Linux == nil && result.OPNsense == nil && result.OpenWrt == nil {
		return nil, ErrInvalidPlan
	}
	slices.SortFunc(result.Scopes, func(a, b StagedRouteScope) int { return compareHostScopes(a.RouteScope, b.RouteScope) })
	encoded, err := json.Marshal(result)
	if err != nil || len(encoded) > maxPlanIRBytes {
		return nil, ErrInvalidPlan
	}
	return encoded, nil
}

// VerifyStagedRouteNodeArtifact validates the scoped program and returns only
// the exact stage requested and the prerequisites pinned in its PlanHash.
func VerifyStagedRouteNodeArtifact(raw []byte, tenant string, scope StagedRouteScope, stage domain.NativeStage, hash string) (StagedRouteNodeArtifact, StagedRouteOperation, error) {
	var candidate, empty StagedRouteNodeArtifact
	var missing StagedRouteOperation
	if len(raw) == 0 || len(raw) > maxPlanIRBytes || !validPathDigest(hash) || !decodeCanonicalArtifact(raw, &candidate) ||
		candidate.SchemaVersion != StagedRouteNodeArtifactSchema || !IsStagedRouteCompiler(candidate.Inputs.CompilerVersion) ||
		!slices.Contains(mixedActivationStages[:], stage) ||
		(candidate.Inputs.CompilerVersion == LinuxDevicePolicyReleaseCompiler && len(candidate.Scopes) != 1) ||
		(candidate.Inputs.CompilerVersion != LinuxDevicePolicyReleaseCompiler && len(candidate.Scopes) < 2) ||
		len(candidate.Scopes) > maxPlanSteps/len(mixedActivationStages) ||
		len(candidate.Steps) != len(candidate.Scopes)*len(mixedActivationStages) {
		return empty, missing, ErrInvalidPlan
	}
	localDigest, err := candidate.programDigest(tenant, scope)
	if err != nil {
		return empty, missing, err
	}
	owners, err := stagedRouteStepOwners(candidate, scope, localDigest)
	if err != nil {
		return empty, missing, err
	}
	identity, err := bindNativePlanDigest(tenant, candidate.Inputs, candidate.IRDigest, candidate.Steps)
	if err != nil || identity.Hash != hash || !sameNativeSteps(identity.Steps, candidate.Steps) {
		return empty, missing, ErrInvalidPlan
	}
	local := owners[mixedStageID(scope.Platform, mixedStageRef{scope.RouteScope, stage})]
	if local.Step.ID == "" {
		return empty, missing, ErrInvalidPlan
	}
	result := StagedRouteOperation{Local: local}
	for _, id := range local.Step.Prerequisites {
		result.Prerequisites = append(result.Prerequisites, owners[id])
	}
	return candidate, result, nil
}

func (candidate StagedRouteNodeArtifact) programDigest(tenant string, scope StagedRouteScope) (string, error) {
	var program any
	switch scope.Platform {
	case RoutePlatformLinux:
		if candidate.Linux == nil || candidate.OPNsense != nil || candidate.OpenWrt != nil || candidate.Linux.scope() != scope.RouteScope {
			return "", ErrInvalidPlan
		}
		if candidate.Inputs.CompilerVersion == LinuxDevicePolicyReleaseCompiler ||
			candidate.Inputs.CompilerVersion == LinuxDevicePolicySelectorReleaseCompiler {
			selectors := candidate.Inputs.CompilerVersion == LinuxDevicePolicySelectorReleaseCompiler
			if candidate.Linux.RetireMesh || !validLinuxDeviceStage(*candidate.Linux, selectors) {
				return "", ErrInvalidPlan
			}
		} else if candidate.Linux.Program.DevicePolicy != nil || len(candidate.Linux.PrerequisiteScopes) != 0 || len(candidate.Linux.ExistingSNAT) != 0 ||
			candidate.Inputs.CompilerVersion != MixedRouteReleaseCompilerV3 && len(candidate.Linux.MeshReturn) != 0 ||
			!candidate.Linux.validReturn(tenant, candidate.Steps) ||
			!candidate.Linux.validDNS(tenant) ||
			!candidate.Linux.validMeshEgress(candidate.Inputs.CompilerVersion) ||
			checkHostNativeProgram(candidate.Linux.LinuxHostNativePlan, tenant) != nil {
			return "", ErrInvalidPlan
		}
		program = candidate.Linux
	case RoutePlatformOPNsense:
		if candidate.Inputs.CompilerVersion == LinuxDevicePolicyReleaseCompiler ||
			candidate.Inputs.CompilerVersion == LinuxDevicePolicySelectorReleaseCompiler || candidate.OPNsense == nil ||
			candidate.Linux != nil || candidate.OpenWrt != nil || candidate.OPNsense.Native.scope() != scope.RouteScope {
			return "", ErrInvalidPlan
		}
		if candidate.OPNsense.Native.Policy != nil {
			if candidate.Inputs.CompilerVersion != MixedRouteReleaseCompilerV3 || !validStagedPreparedPF(tenant, *candidate.OPNsense) {
				return "", ErrInvalidPlan
			}
			program = candidate.OPNsense
			break
		}
		if len(candidate.OPNsense.PreparedPaths) != 0 || len(candidate.OPNsense.Native.PrerequisiteScopes) != 0 ||
			!validMixedPFProgram(candidate.OPNsense.Native, tenant) || !validMixedPFReturns(tenant, *candidate.OPNsense) ||
			!candidate.OPNsense.validLinuxTransitReferences(candidate.Steps) {
			return "", ErrInvalidPlan
		}
		if candidate.Inputs.CompilerVersion != MixedRouteReleaseCompilerV3 && slices.ContainsFunc(candidate.OPNsense.ReturnPaths,
			func(path OPNsenseReturnPath) bool { return path.MeshOrigin != nil }) {
			return "", ErrInvalidPlan
		}
		program = candidate.OPNsense
	case RoutePlatformOpenWrt:
		if candidate.Inputs.CompilerVersion != MixedRouteReleaseCompilerV3 || candidate.OpenWrt == nil || candidate.Linux != nil || candidate.OPNsense != nil ||
			candidate.OpenWrt.scope() != scope.RouteScope || !validStagedOpenWrtPolicy(tenant, *candidate.OpenWrt) {
			return "", ErrInvalidPlan
		}
		program = candidate.OpenWrt
	default:
		return "", ErrInvalidPlan
	}
	bytes, err := json.Marshal(program)
	if err != nil {
		return "", ErrInvalidPlan
	}
	sum := sha256.Sum256(bytes)
	return hex.EncodeToString(sum[:]), nil
}

func stagedRouteStepOwners(candidate StagedRouteNodeArtifact, local StagedRouteScope, digest string) (map[string]StagedRouteStep, error) {
	owners := make(map[string]StagedRouteStep, len(candidate.Steps))
	for i, scope := range candidate.Scopes {
		if !validPlanID(scope.NodeID) || !validPlanID(scope.NamespaceID) ||
			!stagedRoutePlatform(scope.Platform) || scope.Platform == RoutePlatformOpenWrt && candidate.Inputs.CompilerVersion != MixedRouteReleaseCompilerV3 ||
			i > 0 && (compareHostScopes(candidate.Scopes[i-1].RouteScope, scope.RouteScope) >= 0 ||
				candidate.Scopes[i-1].NodeID == scope.NodeID && candidate.Scopes[i-1].Platform != scope.Platform) {
			return nil, ErrInvalidPlan
		}
		for _, stage := range mixedActivationStages {
			id := mixedStageID(scope.Platform, mixedStageRef{scope.RouteScope, stage})
			owners[id] = StagedRouteStep{Scope: scope, Step: domain.NativePlanStep{Stage: stage}}
		}
	}
	scopeDigests := make(map[StagedRouteScope]string, len(candidate.Scopes))
	for _, step := range candidate.Steps {
		expected, exists := owners[step.ID]
		if !exists || expected.Step.ID != "" || step.NodeID != expected.Scope.NodeID || step.Stage != expected.Step.Stage ||
			expected.Scope == local && step.ArtifactDigest != digest {
			return nil, ErrInvalidPlan
		}
		if previous := scopeDigests[expected.Scope]; previous != "" && previous != step.ArtifactDigest {
			return nil, ErrInvalidPlan
		}
		scopeDigests[expected.Scope] = step.ArtifactDigest
		owners[step.ID] = StagedRouteStep{Scope: expected.Scope, Step: step}
	}
	for _, target := range owners {
		if target.Step.Stage == domain.ActivateIngress {
			for _, stage := range mixedActivationStages[:3] {
				id := mixedStageID(target.Scope.Platform, mixedStageRef{target.Scope.RouteScope, stage})
				if !slices.Contains(target.Step.Prerequisites, id) {
					return nil, ErrInvalidPlan
				}
			}
		}
		for _, id := range target.Step.Prerequisites {
			dependency, exists := owners[id]
			if !exists || !validStagedPrerequisite(target, dependency) {
				return nil, ErrInvalidPlan
			}
		}
	}
	return owners, nil
}

func validStagedPrerequisite(target, dependency StagedRouteStep) bool {
	if target.Scope == dependency.Scope {
		return target.Step.Stage == domain.ActivateIngress && slices.Contains(mixedActivationStages[:3], dependency.Step.Stage)
	}
	return target.Scope.NodeID != dependency.Scope.NodeID && validMixedRemoteStage(target.Step.Stage, dependency.Step.Stage)
}

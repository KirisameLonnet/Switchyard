package compiler

import (
	"encoding/json"

	"switchyard/internal/domain"
)

const LinuxBlockReleaseCompiler = "switchyard.linux-block.release.v1"

// ReleaseCompilerVersion maps a supported capability encoding to its stable
// publication version. The selected backend still validates the entire model.
func ReleaseCompilerVersion(capabilities domain.Snapshot) (string, error) {
	var header struct {
		Schema string `json:"schemaVersion"`
	}
	if capabilities.Kind == domain.SnapshotCapabilities && len(capabilities.Content) <= MaxIntentSnapshotBytes &&
		json.Unmarshal(capabilities.Content, &header) == nil {
		switch header.Schema {
		case CapabilitiesCompileSchema:
			return LinuxBlockReleaseCompiler, nil
		case ScopedBlockCapabilitiesSchema:
			return LinuxScopedBlockReleaseCompiler, nil
		case OpenWrtForwardCapabilitiesSchema:
			return OpenWrtBlockReleaseCompiler, nil
		case OpenWrtPolicyCapabilitiesSchema:
			return OpenWrtPolicyReleaseCompiler, nil
		case OpenWrtRoutedCapabilitiesSchema:
			return OpenWrtRoutedReleaseCompiler, nil
		case LinuxHostCapabilitiesSchema:
			return "switchyard.linux-host.release.v1", nil
		case LinuxTransportCapabilitiesSchema:
			return "switchyard.linux-host.release.v2", nil
		case LinuxDestinationRangeCapabilitiesSchema:
			return "switchyard.linux-host.release.v3", nil
		case LinuxSourceRangeCapabilitiesSchema:
			return "switchyard.linux-host.release.v4", nil
		case LinuxEgressChoiceCapabilitiesSchema:
			return "switchyard.linux-host.release.v5", nil
		case LinuxExistingNATCapabilitiesSchema:
			return LinuxExistingNATReleaseCompiler, nil
		case LinuxWireGuardCapabilitiesSchema:
			return LinuxWireGuardReleaseCompiler, nil
		case LinuxWireGuardRangeCapabilitiesSchema:
			return LinuxWireGuardRangeReleaseCompiler, nil
		case LinuxSelectorCapabilitiesSchema:
			return LinuxSelectorReleaseCompiler, nil
		case LinuxDevicePolicyCapabilitiesSchema:
			return LinuxDevicePolicyReleaseCompiler, nil
		case LinuxDevicePolicySelectorCapabilitiesSchema:
			return LinuxDevicePolicySelectorReleaseCompiler, nil
		case OPNsensePolicyCapabilitiesSchema:
			return OPNsensePolicyReleaseCompiler, nil
		case OPNsenseRouteCapabilitiesSchema:
			return OPNsenseRouteReleaseCompiler, nil
		case MixedRouteCapabilitiesSchema:
			return MixedRouteReleaseCompiler, nil
		case MixedRouteCapabilitiesSchemaV2:
			return MixedRouteReleaseCompilerV2, nil
		case MixedRouteCapabilitiesSchemaV3:
			return MixedRouteReleaseCompilerV3, nil
		}
	}
	return "", CompileDiagnostic{Code: "unsupported-capability", Field: "capabilities.schemaVersion", Details: "unknown capability snapshot"}
}

// CompileArtifact verifies and freezes its inputs before choosing a backend.
// The result is the canonical native release bytes and its bound PlanHash.
func CompileArtifact(tenant, version string, snapshots []domain.Snapshot) ([]byte, string, error) {
	manifest, byKind, analysis, err := freezeCompileInputs(tenant, version, snapshots)
	if err != nil {
		return nil, "", err
	}
	if version == MixedRouteReleaseCompiler {
		plan, err := compileMixedRoutes(tenant, manifest, byKind, analysis.Resolved)
		if err != nil {
			return nil, "", err
		}
		data, err := json.Marshal(plan)
		if err != nil || len(data) > maxPlanIRBytes {
			return nil, "", ErrInvalidPlan
		}
		return data, plan.PlanHash, nil
	}
	if version == LinuxDevicePolicyReleaseCompiler || version == LinuxDevicePolicySelectorReleaseCompiler {
		plan, err := compileLinuxDevicePolicyRelease(tenant, manifest, byKind, analysis.Resolved)
		if err != nil {
			return nil, "", err
		}
		data, err := json.Marshal(plan)
		if err != nil || len(data) > maxPlanIRBytes {
			return nil, "", ErrInvalidPlan
		}
		return data, plan.PlanHash, nil
	}
	if IsStagedRouteCompiler(version) {
		plan, err := compileMixedRoutesV2(tenant, manifest, byKind, analysis)
		if err != nil {
			return nil, "", err
		}
		data, err := json.Marshal(plan)
		if err != nil || len(data) > maxPlanIRBytes {
			return nil, "", ErrInvalidPlan
		}
		return data, plan.PlanHash, nil
	}
	backend, err := ReleaseCompilerVersion(byKind[domain.SnapshotCapabilities])
	if err != nil {
		return nil, "", err
	}
	if backend == LinuxExistingNATReleaseCompiler && version != backend {
		return nil, "", CompileDiagnostic{Code: "unsupported-capability", Field: "compilerVersion", Details: "existing NAT requires the v6 Linux release compiler"}
	}
	if (backend == LinuxScopedBlockReleaseCompiler || version == LinuxScopedBlockReleaseCompiler) && version != backend {
		return nil, "", CompileDiagnostic{Code: "unsupported-capability", Field: "compilerVersion", Details: "destination scope requires its bound Linux release compiler"}
	}
	if isWireGuardCompiler(backend) && version != backend {
		return nil, "", CompileDiagnostic{Code: "unsupported-capability", Field: "compilerVersion", Details: "direct WireGuard requires its bound Linux release compiler"}
	}
	if backend == MixedRouteReleaseCompiler || IsStagedRouteCompiler(backend) {
		return nil, "", CompileDiagnostic{Code: "unsupported-capability", Field: "compilerVersion", Details: "mixed route capabilities require their bound release compiler"}
	}
	var compilation any
	var hash string
	switch backend {
	case LinuxBlockReleaseCompiler, LinuxScopedBlockReleaseCompiler:
		plan, err := compileLinuxBlocks(tenant, manifest, byKind, analysis.Resolved)
		if err != nil {
			return nil, "", err
		}
		compilation, hash = plan, plan.PlanHash
	case OpenWrtBlockReleaseCompiler:
		plan, err := compileOpenWrtBlocks(tenant, manifest, byKind, analysis.Resolved)
		if err != nil {
			return nil, "", err
		}
		compilation, hash = plan, plan.PlanHash
	case OpenWrtPolicyReleaseCompiler:
		plan, err := compileOpenWrtPolicyRelease(tenant, manifest, byKind, analysis.Resolved)
		if err != nil {
			return nil, "", err
		}
		compilation, hash = plan, plan.PlanHash
	case OpenWrtRoutedReleaseCompiler:
		plan, err := compileOpenWrtRoutedRelease(tenant, manifest, byKind, analysis.Resolved)
		if err != nil {
			return nil, "", err
		}
		compilation, hash = plan, plan.PlanHash
	case OPNsensePolicyReleaseCompiler:
		plan, err := compileOPNsensePolicyRelease(tenant, manifest, byKind, analysis)
		if err != nil {
			return nil, "", err
		}
		compilation, hash = plan, plan.PlanHash
	case OPNsenseRouteReleaseCompiler:
		plan, err := compileOPNsenseRoutes(tenant, manifest, byKind, analysis.Resolved)
		if err != nil {
			return nil, "", err
		}
		compilation, hash = plan, plan.PlanHash
	default:
		plan, err := compileLinuxHostRoutes(tenant, manifest, byKind, analysis.Resolved)
		if err != nil {
			return nil, "", err
		}
		compilation, hash = plan, plan.PlanHash
	}
	data, err := json.Marshal(compilation)
	if err != nil {
		return nil, "", err
	}
	return data, hash, nil
}

// ValidateObservations checks the registered observation model and ownership
// independently of which paths a future policy selects.
func ValidateObservations(tenant, version string, snapshots []domain.Snapshot) error {
	manifest, byKind, analysis, err := freezeCompilationSnapshots(tenant, version, snapshots)
	if err != nil {
		return err
	}
	backend, err := ReleaseCompilerVersion(byKind[domain.SnapshotCapabilities])
	if err != nil {
		return err
	}
	if (backend == LinuxScopedBlockReleaseCompiler || version == LinuxScopedBlockReleaseCompiler) && version != backend {
		return ErrCompile
	}
	switch backend {
	case LinuxBlockReleaseCompiler, LinuxScopedBlockReleaseCompiler:
		_, err = compileLinuxBlocks(tenant, manifest, byKind, analysis.Resolved)
	case LinuxDevicePolicyReleaseCompiler, LinuxDevicePolicySelectorReleaseCompiler:
		if version != backend {
			return ErrCompile
		}
		_, err = readLinuxDevicePolicyCapabilities(tenant, byKind[domain.SnapshotCapabilities])
	case OpenWrtBlockReleaseCompiler:
		_, err = compileOpenWrtBlocks(tenant, manifest, byKind, analysis.Resolved)
	case OpenWrtPolicyReleaseCompiler:
		if version != backend {
			return ErrCompile
		}
		_, err = readOpenWrtPolicyObservations(tenant, byKind)
	case OpenWrtRoutedReleaseCompiler:
		if version != backend {
			return ErrCompile
		}
		_, err = readOpenWrtRoutedObservations(tenant, byKind)
	case OPNsensePolicyReleaseCompiler:
		if version != backend {
			return ErrCompile
		}
		_, err = readOPNsensePolicyObservations(tenant, byKind)
	case OPNsenseRouteReleaseCompiler:
		_, err = readOPNsenseObservations(tenant, byKind)
	case MixedRouteReleaseCompiler:
		if version != backend {
			return CompileDiagnostic{Code: "unsupported-capability", Field: "compilerVersion", Details: "mixed route capabilities require their bound release compiler"}
		}
		_, _, err = readMixedObservations(tenant, byKind)
	case MixedRouteReleaseCompilerV2, MixedRouteReleaseCompilerV3:
		if version != backend {
			return CompileDiagnostic{Code: "unsupported-capability", Field: "compilerVersion", Details: "staged route capabilities require their bound release compiler"}
		}
		_, _, _, err = readStagedObservations(tenant, version, byKind)
	default:
		_, err = readHostObservations(tenant, byKind)
	}
	return err
}

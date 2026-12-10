package compiler

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"

	"switchyard/internal/domain"
)

func ResolvePreparationIntent(job domain.PolicyPreparationJob) (domain.ResolvedPolicy, error) {
	if job.OPNsenseMesh != nil {
		candidate, err := OPNsenseMeshPreparationCandidate(job.Scope, *job.OPNsenseMesh)
		if err != nil || !bytes.Equal(candidate, job.Candidate) {
			return domain.ResolvedPolicy{}, domain.ErrPolicyPreparation
		}
		return domain.ResolvedPolicy{TenantID: job.Scope.TenantID}, nil
	}
	if job.OpenWrtMesh != nil {
		candidate, err := OpenWrtMeshIntent(job.Scope.TenantID, *job.OpenWrtMesh)
		if err != nil || !bytes.Equal(candidate, job.Candidate) {
			return domain.ResolvedPolicy{}, domain.ErrPolicyPreparation
		}
		analysis, err := AnalyzeIntentSnapshot(job.Scope.TenantID, domain.Snapshot{Kind: domain.SnapshotIntent,
			Version: "mesh-terminal", Content: candidate, Digest: policyDigest(candidate)})
		return analysis.Resolved, err
	}
	if len(job.DevicePolicy) != 0 {
		projection, err := DecodeDevicePolicyPreparation(job)
		if err != nil {
			return domain.ResolvedPolicy{}, err
		}
		analysis, err := AnalyzeIntentSnapshot(job.Scope.TenantID, projection.Intent)
		return analysis.Resolved, err
	}
	analysis, err := preparationDraftAnalysis(job.Baseline, job.Candidate, job.BaseRevision)
	if err != nil {
		return domain.ResolvedPolicy{}, err
	}
	if job.OpenWrtDNSGroup != nil || analysis.OpenWrtDNSWithdrawn {
		var baseline OpenWrtPolicyCapabilities
		if !decodeCanonicalArtifact(job.Baseline.Capabilities.Content, &baseline) || baseline.SchemaVersion != OpenWrtPolicyCapabilitiesSchema {
			return domain.ResolvedPolicy{}, domain.ErrPolicyPreparation
		}
		if analysis.OpenWrtDNSWithdrawn && baseline.Model.DNS == nil {
			return domain.ResolvedPolicy{}, openWrtDNSProfileError(baseline.Model.NodeID)
		}
		if _, err := OpenWrtDNSPreparationModel(job, baseline); err != nil {
			return domain.ResolvedPolicy{}, err
		}
	} else if len(job.OPNsenseDNSGroups) != 0 {
		var baseline OPNsensePolicyCapabilities
		if !decodeCanonicalArtifact(job.Baseline.Capabilities.Content, &baseline) || baseline.SchemaVersion != OPNsensePolicyCapabilitiesSchema {
			return domain.ResolvedPolicy{}, domain.ErrPolicyPreparation
		}
		if _, err := OPNsenseDNSPreparationProgram(job, baseline); err != nil {
			return domain.ResolvedPolicy{}, err
		}
	} else if err := ValidateDNSPolicyTarget(analysis, "", ""); err != nil {
		return domain.ResolvedPolicy{}, err
	}
	return analysis.Resolved, nil
}

func DecodeDevicePolicyPreparation(job domain.PolicyPreparationJob) (DevicePolicyPreparation, error) {
	var projection DevicePolicyPreparation
	baseline, _ := json.Marshal(job.Baseline)
	if !decodeCanonicalArtifact(job.DevicePolicy, &projection) || projection.Scope != job.Scope ||
		projection.BaselineDigest != policyDigest(baseline) || !validPathDigest(projection.TemplateDigest) ||
		projection.Intent.Kind != domain.SnapshotIntent || !bytes.Equal(projection.Intent.Content, job.Candidate) ||
		projection.Intent.Digest != policyDigest(job.Candidate) || projection.Inventory.Kind != domain.SnapshotInventory ||
		projection.Inventory.Digest != policyDigest(projection.Inventory.Content) ||
		!projection.onePlatform() {
		return DevicePolicyPreparation{}, domain.ErrPolicyPreparation
	}
	if projection.OpenWrt != nil && projection.OpenWrt.Model.RemovalOf != "" ||
		projection.OPNsense != nil && (projection.OPNsense.Model.RemovalOf != "" || projection.OPNsense.RemovalAnchor != "") ||
		projection.Linux != nil && projection.Linux.WithdrawalOf != "" {
		batch, device := job.DevicePolicyDeployment()
		if job.BaseRevision == 0 || !device || slices.ContainsFunc(batch.Rows, func(row domain.DevicePolicyRoleChange) bool { return row.Binding.Managed }) {
			return DevicePolicyPreparation{}, domain.ErrPolicyPreparation
		}
	}
	if openWrt := projection.OpenWrt; openWrt != nil && openWrt.Model.RemovalOf != "" {
		var prior OpenWrtPolicyCapabilities
		if !decodeCanonicalArtifact(job.Baseline.Capabilities.Content, &prior) || !validOpenWrtPolicyCapabilities(job.Scope.TenantID, prior) ||
			len(prior.Preparation.Candidate.Program.Routing.ManagedSources) == 0 || !reflect.DeepEqual(openWrt.Prior, prior.Preparation) ||
			openWrt.Model.RemovalOf != OpenWrtPolicyProgramDigest(prior.Preparation.Candidate.Program) ||
			openWrt.Candidate.Program.RemovalOf != openWrt.Model.RemovalOf || ValidateOpenWrtPolicy(openWrt.Candidate.Program) != nil {
			return DevicePolicyPreparation{}, domain.ErrPolicyPreparation
		}
	}
	if pf := projection.OPNsense; pf != nil && (pf.Model.RemovalOf != "" || pf.RemovalAnchor != "") {
		var prior OPNsensePolicyCapabilities
		program, err := compileOPNsensePolicyRemoval(job.Scope.TenantID, pf.Model)
		if err != nil || !decodeCanonicalArtifact(job.Baseline.Capabilities.Content, &prior) || prior.SchemaVersion != OPNsensePolicyCapabilitiesSchema ||
			!ValidOPNsensePolicyPreparation(prior.Preparation) || !reflect.DeepEqual(pf.Prior, prior.Preparation) ||
			!OPNsensePolicyRemovalMatches(program, prior.Preparation.Program) ||
			!NeutralOPNsenseDevicePolicyAnchor(pf.Model.Lease, []string{pf.RemovalAnchor}) ||
			!exactOPNsenseAnchorInGroup(pf.Prior.OriginalRows, pf.RemovalAnchor) {
			return DevicePolicyPreparation{}, domain.ErrPolicyPreparation
		}
	}
	if linux := projection.Linux; linux != nil {
		old, err := readLinuxDevicePolicyCapabilities(job.Scope.TenantID, job.Baseline.Capabilities)
		if err != nil || linux.Model.Scope != job.Scope || linux.ProgramDigest != "" ||
			!sameLinuxDeviceTemplate(old, *linux) || (job.BaseRevision == 0) != (old.ProgramDigest == "") ||
			linux.WithdrawalOf != "" && (linux.WithdrawalOf != old.ProgramDigest || old.WithdrawalOf != "") {
			return DevicePolicyPreparation{}, domain.ErrPolicyPreparation
		}
	}
	return projection, nil
}

func PolicyPreparationScope(inputs domain.CompilationInputs) (domain.NodeRecoveryScope, bool) {
	switch backend, _ := ReleaseCompilerVersion(inputs.Capabilities); backend {
	case LinuxDevicePolicyReleaseCompiler, LinuxDevicePolicySelectorReleaseCompiler:
		c, err := readLinuxDevicePolicyCapabilities(inputs.TenantID, inputs.Capabilities)
		return c.Model.Scope, err == nil
	case OpenWrtPolicyReleaseCompiler:
		var c OpenWrtPolicyCapabilities
		if !decodeCanonicalArtifact(inputs.Capabilities.Content, &c) {
			return domain.NodeRecoveryScope{}, false
		}
		return domain.NodeRecoveryScope{TenantID: c.Model.OwnerTenant, NodeID: c.Model.NodeID, NamespaceID: c.Model.NamespaceID}, true
	case OPNsensePolicyReleaseCompiler:
		var c OPNsensePolicyCapabilities
		if !decodeCanonicalArtifact(inputs.Capabilities.Content, &c) {
			return domain.NodeRecoveryScope{}, false
		}
		m := c.Preparation.Program.Model
		return domain.NodeRecoveryScope{TenantID: m.TenantID, NodeID: m.NodeID, NamespaceID: m.NamespaceID}, true
	default:
		return domain.NodeRecoveryScope{}, false
	}
}

func DevicePolicyDestinationScope(inputs domain.CompilationInputs) (*domain.LinuxBlockScope, bool) {
	var destinations *domain.LinuxBlockScope
	switch backend, _ := ReleaseCompilerVersion(inputs.Capabilities); backend {
	case LinuxDevicePolicyReleaseCompiler, LinuxDevicePolicySelectorReleaseCompiler:
		c, err := readLinuxDevicePolicyCapabilities(inputs.TenantID, inputs.Capabilities)
		if err == nil {
			destinations = &c.Model.Destinations
		}
	case OpenWrtPolicyReleaseCompiler:
		var capabilities OpenWrtPolicyCapabilities
		if decodeCanonicalArtifact(inputs.Capabilities.Content, &capabilities) {
			destinations = capabilities.Model.Scope
		}
	case OPNsensePolicyReleaseCompiler:
		var capabilities OPNsensePolicyCapabilities
		if decodeCanonicalArtifact(inputs.Capabilities.Content, &capabilities) {
			destinations = &capabilities.Preparation.Program.Model.Scope
		}
	}
	if destinations == nil {
		return nil, false
	}
	scope, err := destinations.Canonical()
	if err != nil {
		return nil, false
	}
	return &scope, true
}

// ValidatePolicyPreparation limits a fresh node preflight to the exact
// existing owned resources. The next release still recompiles the candidate.
func ValidatePolicyPreparation(job domain.PolicyPreparationJob, result []byte) bool {
	switch backend, _ := ReleaseCompilerVersion(job.Baseline.Capabilities); backend {
	case OpenWrtPolicyReleaseCompiler:
		var old, next OpenWrtPolicyCapabilities
		if !decodeCanonicalArtifact(job.Baseline.Capabilities.Content, &old) || !decodeCanonicalArtifact(result, &next) ||
			next.SchemaVersion != OpenWrtPolicyCapabilitiesSchema || !ValidOpenWrtPolicyPreparation(next.Preparation) {
			return false
		}
		model, err := OpenWrtDNSPreparationModel(job, old)
		if err != nil {
			return false
		}
		model.ForwardingBaseDigest = next.Model.ForwardingBaseDigest
		model.ClassifierBaseDigest = next.Model.ClassifierBaseDigest
		return reflect.DeepEqual(model, next.Model) && reflect.DeepEqual(old.DNSResolver, next.DNSResolver) &&
			reflect.DeepEqual(old.Model.DNS, next.Preparation.Candidate.PreviousDNS)
	case OPNsensePolicyReleaseCompiler:
		var old, next OPNsensePolicyCapabilities
		if !decodeCanonicalArtifact(job.Baseline.Capabilities.Content, &old) || !decodeCanonicalArtifact(result, &next) ||
			next.SchemaVersion != OPNsensePolicyCapabilitiesSchema || !ValidOPNsensePolicyPreparation(next.Preparation) {
			return false
		}
		if len(job.OPNsenseDNSGroups) != 0 || old.Preparation.Program.DNS != nil || next.Preparation.DNS != nil {
			program, err := OPNsenseDNSPreparationProgram(job, old)
			return err == nil && next.Preparation.DNS != nil && reflect.DeepEqual(next.Preparation.DNS.Previous, old.Preparation.Program.DNS) &&
				reflect.DeepEqual(program, next.Preparation.Program)
		}
		prior, _ := json.Marshal(old.Preparation.Program.Model)
		current, _ := json.Marshal(next.Preparation.Program.Model)
		return bytes.Equal(prior, current)
	default:
		return false
	}
}

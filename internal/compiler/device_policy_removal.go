package compiler

import (
	"encoding/json"

	"switchyard/internal/domain"
)

// OpenWrtPolicyProgramDigest identifies the owned native program exactly,
// including its leased chains and source classifiers.
func OpenWrtPolicyProgramDigest(program domain.OpenWrtPolicyProgram) string {
	raw, _ := json.Marshal(program)
	return policyDigest(raw)
}

// BuildDevicePolicyRemovalPreparation is the explicit last-device transition
// for OpenWrt and OPNsense. The store must verify the exact published predecessor and the
// last role's unbinding before calling it. A normal empty policy is rejected.
func BuildDevicePolicyRemovalPreparation(deployment DevicePolicyDeployment, baseline, template domain.CompilationInputs) (DevicePolicyPreparation, error) {
	var empty DevicePolicyPreparation
	scope := deployment.manifest.Scope
	if deployment.policies == nil || len(deployment.manifest.Roles) != 0 || baseline.TenantID != scope.TenantID || template.TenantID != scope.TenantID ||
		template.ResourceID != baseline.ResourceID || baseline.Generation == 0 || template.Generation == 0 || baseline.RoleBinding != nil ||
		template.RoleBinding != nil || baseline.RoleBindingRemovalOnly || template.RoleBindingRemovalOnly {
		return empty, domain.ErrRoleBindingFacts
	}
	baseScope, baseOK := PolicyPreparationScope(baseline)
	templateScope, templateOK := PolicyPreparationScope(template)
	if !baseOK || !templateOK || baseScope != scope || templateScope != scope {
		return empty, ErrDevicePolicyRemovalRequired
	}
	doc := intentDocument{SchemaVersion: IntentSnapshotSchemaVersion, TenantID: scope.TenantID,
		Default: intentAction{Kind: string(domain.ActionBlock)}, Rules: []intentRule{}, Groups: []intentGroup{}}
	raw, _ := json.Marshal(doc)
	baselineRaw, _ := json.Marshal(baseline)
	templateRaw, _ := json.Marshal(template)
	baseDigest := policyDigest(baselineRaw)
	intent := domain.Snapshot{Kind: domain.SnapshotIntent, Version: "device-policy-removal-" + policyDigest([]byte(deployment.Digest()+baseDigest)), Digest: policyDigest(raw), Content: raw}
	inventory, _ := json.Marshal(compileInventory{SchemaVersion: InventoryCompileSchema, Complete: true, Ingress: []compileIngress{}})
	projection := DevicePolicyPreparation{Scope: scope, BaselineDigest: baseDigest, TemplateDigest: policyDigest(templateRaw), Intent: intent,
		Inventory: domain.Snapshot{Kind: domain.SnapshotInventory, Version: intent.Version, Digest: policyDigest(inventory), Content: inventory}}
	if backend, _ := ReleaseCompilerVersion(baseline.Capabilities); backend == LinuxDevicePolicyReleaseCompiler ||
		backend == LinuxDevicePolicySelectorReleaseCompiler {
		selected, err := selectLinuxDevicePreparation(baseline, template, true)
		if err != nil {
			return empty, err
		}
		projection.Linux = &selected
		return projection, nil
	}
	if OPNsensePolicyNativeInputs(baseline) && OPNsensePolicyNativeInputs(template) {
		selected, err := buildOPNsenseDevicePolicyRemoval(baseline, template, intent)
		if err != nil {
			return empty, err
		}
		projection.OPNsense = selected
		return projection, nil
	}
	if !OpenWrtPolicyNativeInputs(baseline) || !OpenWrtPolicyNativeInputs(template) {
		return empty, ErrDevicePolicyRemovalRequired
	}
	read := func(inputs domain.CompilationInputs) (OpenWrtPolicyCapabilities, error) {
		_, byKind, _, err := freezeCompileInputs(scope.TenantID, OpenWrtPolicyReleaseCompiler, []domain.Snapshot{intent, inputs.Inventory, inputs.Capabilities, inputs.Sources})
		if err != nil {
			return OpenWrtPolicyCapabilities{}, err
		}
		return readOpenWrtPolicyObservations(scope.TenantID, byKind)
	}
	old, err := read(baseline)
	if err != nil || old.Model.Scope == nil || len(old.Model.Sources) == 0 || old.Model.RemovalOf != "" {
		return empty, domain.ErrRoleBindingFacts
	}
	registered, err := read(template)
	prior := old.Preparation.Candidate
	if err != nil || registered.Model.Lease != old.Model.Lease || registered.Model.Scope == nil ||
		!sameDevicePolicyScope(*registered.Model.Scope, *old.Model.Scope) ||
		registered.Preparation.Candidate.NamespaceDevice != prior.NamespaceDevice || registered.Preparation.Candidate.NamespaceInode != prior.NamespaceInode {
		return empty, domain.ErrRoleBindingFacts
	}
	model := old.Model
	model.Sources, model.Egresses = []domain.LinuxForwardBlock{}, []OpenWrtPolicyEgress{}
	model.RemovalOf = OpenWrtPolicyProgramDigest(prior.Program)
	block := domain.Action{Kind: domain.ActionBlock}
	program, err := CompileOpenWrtPolicyProgram(scope.TenantID, domain.Policy{Default: &block}, model)
	if err != nil {
		return empty, err
	}
	candidate := domain.OpenWrtPolicyCandidate{NamespaceDevice: prior.NamespaceDevice, NamespaceInode: prior.NamespaceInode, Program: program,
		Paths: []domain.OpenWrtPolicyRouteLease{}}
	projection.OpenWrt = &OpenWrtDevicePolicyPreparation{Prior: old.Preparation, Model: model, Candidate: candidate}
	return projection, nil
}

func buildOPNsenseDevicePolicyRemoval(baseline, template domain.CompilationInputs, intent domain.Snapshot) (*OPNsenseDevicePolicyPreparation, error) {
	read := func(inputs domain.CompilationInputs) (domain.OPNsensePolicyPreparation, error) {
		_, byKind, _, err := freezeCompileInputs(baseline.TenantID, OPNsensePolicyReleaseCompiler, []domain.Snapshot{intent, inputs.Inventory, inputs.Capabilities, inputs.Sources})
		if err != nil {
			return domain.OPNsensePolicyPreparation{}, err
		}
		return readOPNsensePolicyObservations(baseline.TenantID, byKind)
	}
	prior, err := read(baseline)
	if err != nil || len(prior.Program.Model.Sources) == 0 || prior.Removal != nil {
		return nil, domain.ErrRoleBindingFacts
	}
	registered, err := read(template)
	old, model := registered.Program.Model, prior.Program.Model
	if err != nil || old.Lease != model.Lease || old.SystemVersion != model.SystemVersion ||
		!sameDevicePolicyScope(old.Scope, model.Scope) || registered.ExternalModelDigest != prior.ExternalModelDigest ||
		registered.NativeUnmanagedDigest != prior.NativeUnmanagedDigest || registered.Removal != nil {
		return nil, domain.ErrRoleBindingFacts
	}
	anchor := ""
	for _, row := range registered.OriginalRows {
		if NeutralOPNsenseDevicePolicyAnchor(model.Lease, []string{row}) {
			if anchor != "" {
				return nil, domain.ErrRoleBindingFacts
			}
			anchor = row
		}
	}
	if anchor == "" || !exactOPNsenseAnchorInGroup(prior.OriginalRows, anchor) {
		return nil, domain.ErrRoleBindingFacts
	}
	model.Sources, model.Egresses = []domain.OPNsensePolicySource{}, []domain.OPNsensePolicyEgress{}
	model.RemovalOf = OPNsensePolicyProgramDigest(prior.Program)
	if _, err := compileOPNsensePolicyRemoval(baseline.TenantID, model); err != nil {
		return nil, err
	}
	return &OPNsenseDevicePolicyPreparation{Prior: prior, Model: model, RemovalAnchor: anchor}, nil
}

func OPNsensePolicyNativeInputs(inputs domain.CompilationInputs) bool {
	backend, err := ReleaseCompilerVersion(inputs.Capabilities)
	return err == nil && backend == OPNsensePolicyReleaseCompiler
}

func CompilationInputsRequestOPNsenseRemoval(inputs domain.CompilationInputs) bool {
	if !OPNsensePolicyNativeInputs(inputs) {
		return false
	}
	var capabilities OPNsensePolicyCapabilities
	return json.Unmarshal(inputs.Capabilities.Content, &capabilities) == nil &&
		(capabilities.Preparation.Program.Model.RemovalOf != "" || capabilities.Preparation.Removal != nil)
}

func OpenWrtPolicyNativeInputs(inputs domain.CompilationInputs) bool {
	backend, err := ReleaseCompilerVersion(inputs.Capabilities)
	return err == nil && backend == OpenWrtPolicyReleaseCompiler
}

// CompilationInputsRequestOpenWrtRemoval detects the internal marker on the
// ordinary input registration path, which must never advance it.
func CompilationInputsRequestOpenWrtRemoval(inputs domain.CompilationInputs) bool {
	if !OpenWrtPolicyNativeInputs(inputs) {
		return false
	}
	var capabilities OpenWrtPolicyCapabilities
	return json.Unmarshal(inputs.Capabilities.Content, &capabilities) == nil &&
		(capabilities.Model.RemovalOf != "" || capabilities.Preparation.Candidate.Program.RemovalOf != "")
}

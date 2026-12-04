package compiler

import (
	"encoding/json"
	"math"
	"net/netip"
	"reflect"
	"slices"

	"switchyard/internal/domain"
)

// DevicePolicyPreparation is an unverified candidate against exact existing
// node inputs. Prior native preparation stays separate from the next model.
type DevicePolicyPreparation struct {
	Scope          domain.NodeRecoveryScope         `json:"scope"`
	BaselineDigest string                           `json:"baselineSha256"`
	TemplateDigest string                           `json:"templateSha256"`
	Intent         domain.Snapshot                  `json:"intent"`
	Inventory      domain.Snapshot                  `json:"inventory"`
	OpenWrt        *OpenWrtDevicePolicyPreparation  `json:"openwrt,omitempty"`
	OPNsense       *OPNsenseDevicePolicyPreparation `json:"opnsense,omitempty"`
	Linux          *LinuxDevicePolicyCapabilities   `json:"linux,omitempty"`
}

type OpenWrtDevicePolicyPreparation struct {
	Prior     domain.OpenWrtPolicyPreparation `json:"prior"`
	Model     OpenWrtPolicyModel              `json:"model"`
	Candidate domain.OpenWrtPolicyCandidate   `json:"candidate"`
}

type OPNsenseDevicePolicyPreparation struct {
	Prior         domain.OPNsensePolicyPreparation `json:"prior"`
	Model         domain.OPNsensePolicyModel       `json:"model"`
	RemovalAnchor string                           `json:"removalAnchor,omitempty"`
	Continuation  *PFContinuationPreflight         `json:"pfContinuation,omitempty"`
}

// BuildDevicePolicyPreparation selects only classifiers and egresses covered
// by exact, already authorized node inputs. The caller supplies the complete
// node desired set and verifies the current active release independently.
func BuildDevicePolicyPreparation(deployment DevicePolicyDeployment, baseline domain.CompilationInputs, verifiedTargets ...domain.EgressTargetReference) (DevicePolicyPreparation, error) {
	return BuildDevicePolicyPreparationFromTemplate(deployment, baseline, baseline, verifiedTargets...)
}

// BuildDevicePolicyPreparationFromTemplate keeps the verified predecessor
// separate from a complete authorized lease catalogue, allowing a subsequent
// rebind after active inputs have been narrowed to an earlier selection.
// Verify and pin both source records, and bind verifiedTargets to the exact
// template native egresses before calling this function.
func BuildDevicePolicyPreparationFromTemplate(deployment DevicePolicyDeployment, baseline, template domain.CompilationInputs, verifiedTargets ...domain.EgressTargetReference) (DevicePolicyPreparation, error) {
	var empty DevicePolicyPreparation
	intent, err := ProjectDevicePolicyIntent(deployment)
	if err != nil {
		return empty, err
	}
	scope := deployment.manifest.Scope
	baselineScope, supported := PolicyPreparationScope(baseline)
	templateScope, templateSupported := PolicyPreparationScope(template)
	if !supported || scope != baselineScope || baseline.TenantID != scope.TenantID ||
		!templateSupported || scope != templateScope || template.TenantID != scope.TenantID ||
		!validPlanID(baseline.ResourceID) || !validPlanID(template.ResourceID) || baseline.Generation == 0 || template.Generation == 0 ||
		baseline.RoleBinding != nil || baseline.RoleBindingRemovalOnly || template.RoleBinding != nil || template.RoleBindingRemovalOnly {
		return empty, domain.ErrRoleBindingFacts
	}
	for _, role := range deployment.manifest.Roles {
		for _, target := range role.EgressTargets {
			if !slices.Contains(verifiedTargets, target) {
				return empty, CompileDiagnostic{Code: "stale-input", Field: "binding.egressTargets", Details: "native template does not verify the pinned egress target revision"}
			}
		}
	}
	version, err := ReleaseCompilerVersion(baseline.Capabilities)
	if err != nil {
		return empty, err
	}
	// Existing sources may contain mutable external rule-source pins. The
	// projected bytes already include their original immutable expansions.
	_, byKind, resolved, err := freezeCompileInputs(scope.TenantID, version, []domain.Snapshot{intent, baseline.Inventory, baseline.Capabilities, baseline.Sources})
	if err != nil {
		return empty, err
	}
	raw, _ := json.Marshal(baseline)
	templateRaw, _ := json.Marshal(template)
	templateInputs := byKind
	if !slices.Equal(raw, templateRaw) {
		templateVersion, err := ReleaseCompilerVersion(template.Capabilities)
		if err != nil || version != templateVersion {
			return empty, domain.ErrRoleBindingFacts
		}
		_, templateInputs, _, err = freezeCompileInputs(scope.TenantID, version, []domain.Snapshot{intent, template.Inventory, template.Capabilities, template.Sources})
		if err != nil {
			return empty, err
		}
	}
	result := DevicePolicyPreparation{Scope: scope, BaselineDigest: policyDigest(raw), TemplateDigest: policyDigest(templateRaw), Intent: intent}
	rows := make([]compileIngress, 0, len(deployment.manifest.Roles))
	for _, role := range deployment.manifest.Roles {
		rows = append(rows, compileIngress{TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID,
			SubjectID: domain.RoleBindingResourceID(role.Version.Intent.Subject), Interface: role.NativeDevice, Sources: slices.Clone(role.Sources)})
	}
	inventory, _ := json.Marshal(compileInventory{SchemaVersion: InventoryCompileSchema, Complete: true, Ingress: rows})
	result.Inventory = domain.Snapshot{Kind: domain.SnapshotInventory, Version: intent.Version, Digest: policyDigest(inventory), Content: inventory}
	switch version {
	case LinuxDevicePolicyReleaseCompiler:
		picked, err := selectLinuxDevicePreparation(baseline, template, false)
		if err != nil {
			return empty, err
		}
		if _, err := CompileLinuxDevicePolicyProgram(deployment, picked.Model); err != nil {
			return empty, err
		}
		result.Linux = &picked
	case OpenWrtPolicyReleaseCompiler:
		old, err := readOpenWrtPolicyObservations(scope.TenantID, byKind)
		if err != nil {
			return empty, err
		}
		if err := deployment.checkNativeModel(scope, old.Model.Scope, domain.InventoryOpenWrtNetifd); err != nil {
			return empty, err
		}
		authorized := old
		if !slices.Equal(raw, templateRaw) {
			authorized, err = readOpenWrtPolicyObservations(scope.TenantID, templateInputs)
			if err != nil || old.Model.Lease != authorized.Model.Lease || old.Model.NFTVersion != authorized.Model.NFTVersion ||
				old.Model.Distribution != authorized.Model.Distribution || old.Model.SystemVersion != authorized.Model.SystemVersion || old.Model.Target != authorized.Model.Target ||
				old.Preparation.Candidate.NamespaceDevice != authorized.Preparation.Candidate.NamespaceDevice || old.Preparation.Candidate.NamespaceInode != authorized.Preparation.Candidate.NamespaceInode {
				return empty, domain.ErrRoleBindingFacts
			}
		}
		result.OpenWrt, err = selectOpenWrtDevicePreparation(deployment, resolved.Resolved.Policy, authorized, rows)
		if err != nil {
			return empty, err
		}
		result.OpenWrt.Prior = old.Preparation
	case OPNsensePolicyReleaseCompiler:
		old, err := readOPNsensePolicyObservations(scope.TenantID, byKind)
		if err != nil {
			return empty, err
		}
		if err := deployment.checkNativeModel(scope, &old.Program.Model.Scope, domain.InventoryOPNsenseConfigd); err != nil {
			return empty, err
		}
		authorized := old
		if !slices.Equal(raw, templateRaw) {
			authorized, err = readOPNsensePolicyObservations(scope.TenantID, templateInputs)
			if err != nil || old.Program.Model.Lease != authorized.Program.Model.Lease || old.Program.Model.SystemVersion != authorized.Program.Model.SystemVersion {
				return empty, domain.ErrRoleBindingFacts
			}
		}
		result.OPNsense, err = selectOPNsenseDevicePreparation(deployment, resolved.Resolved.Policy, authorized, rows)
		if err != nil {
			return empty, err
		}
		result.OPNsense.Prior = old
	default:
		return empty, domain.ErrRoleBindingFacts
	}
	return result, nil
}

func selectOpenWrtDevicePreparation(deployment DevicePolicyDeployment, policy domain.Policy, old OpenWrtPolicyCapabilities, rows []compileIngress) (*OpenWrtDevicePolicyPreparation, error) {
	model := old.Model
	if err := deployment.checkNativeModel(deployment.manifest.Scope, model.Scope, domain.InventoryOpenWrtNetifd); err != nil {
		return nil, err
	}
	if err := verifyDevicePolicyRegisteredEndpoints(deployment, func(ref domain.EgressCandidateReference) bool {
		return ref.SubjectID == "" && slices.ContainsFunc(model.Egresses, func(exit OpenWrtPolicyEgress) bool {
			return exit.ID == ref.CandidateID && exit.LeaseID == ref.LeaseID && nativeEgressFamily(exit.Gateway) == ref.Family
		})
	}); err != nil {
		return nil, err
	}
	model.Sources = nil
	logicalKeys := make(map[devicePolicyClassifier]string)
	for i, row := range rows {
		for _, source := range row.Sources {
			if !slices.ContainsFunc(old.Model.Sources, func(s domain.LinuxForwardBlock) bool {
				return s.Interface == row.Interface && s.Source == source
			}) {
				return nil, devicePolicyAmbiguous("inventory.ingress.sources", "device classifier is outside the registered OpenWrt deployment")
			}
			model.Sources = append(model.Sources, domain.LinuxForwardBlock{SubjectID: row.SubjectID, Interface: row.Interface, Source: source})
			logicalKeys[devicePolicyClassifier{device: row.Interface, source: source}] = deployment.manifest.Roles[i].NativeInterfaceKey
		}
	}
	program, err := CompileOpenWrtPolicyProgram(model.OwnerTenant, policy, model)
	if err != nil {
		return nil, err
	}
	model.Egresses = slices.DeleteFunc(slices.Clone(model.Egresses), func(exit OpenWrtPolicyEgress) bool {
		return !slices.ContainsFunc(program.Routing.Routes, func(r domain.LinuxRouteSelection) bool { return r.EgressID == exit.ID })
	})
	if selected, err := CompileOpenWrtPolicyProgram(model.OwnerTenant, policy, model); err != nil || !reflect.DeepEqual(selected, program) {
		return nil, hostRouteUnsupported("binding.egressTargets", "selected OpenWrt egresses are insufficient for the projected policy")
	}
	base := old.Preparation.Candidate
	candidate, err := BuildOpenWrtPolicyCandidateUsingLeases(program, base.NamespaceDevice, base.NamespaceInode, old.TemplateRouteLeases())
	if err != nil {
		return nil, err
	}
	for i, route := range candidate.Program.Routing.Routes {
		key := logicalKeys[devicePolicyClassifier{device: route.Ingress, source: netip.PrefixFrom(route.Source, route.Source.BitLen())}]
		if key != "" && key != candidate.Paths[i].IngressNetwork {
			return nil, devicePolicyAmbiguous("inventory.ingress.interface", "confirmed OpenWrt network does not match its registered return declaration")
		}
	}
	return &OpenWrtDevicePolicyPreparation{Prior: old.Preparation, Model: model, Candidate: candidate}, nil
}

func selectOPNsenseDevicePreparation(deployment DevicePolicyDeployment, policy domain.Policy, old domain.OPNsensePolicyPreparation, rows []compileIngress) (*OPNsenseDevicePolicyPreparation, error) {
	model := old.Program.Model
	if err := deployment.checkNativeModel(deployment.manifest.Scope, &model.Scope, domain.InventoryOPNsenseConfigd); err != nil {
		return nil, err
	}
	if err := verifyDevicePolicyRegisteredEndpoints(deployment, func(ref domain.EgressCandidateReference) bool {
		return ref.SubjectID == "" && model.Lease.ID == ref.LeaseID && slices.ContainsFunc(model.Egresses, func(exit domain.OPNsensePolicyEgress) bool {
			return exit.ID == ref.CandidateID && nativeEgressFamily(exit.Gateway.NextHop) == ref.Family
		})
	}); err != nil {
		return nil, err
	}
	model.Sources = nil
	for i, row := range rows {
		key := deployment.manifest.Roles[i].NativeInterfaceKey
		for _, source := range row.Sources {
			if key == "" || !slices.ContainsFunc(old.Program.Model.Sources, func(s domain.OPNsensePolicySource) bool {
				return s.Device == row.Interface && s.Source == source && s.InterfaceKey == key
			}) {
				return nil, devicePolicyAmbiguous("inventory.ingress.sources", "device classifier is outside the registered OPNsense deployment")
			}
			model.Sources = append(model.Sources, domain.OPNsensePolicySource{SubjectID: row.SubjectID, InterfaceKey: key, Device: row.Interface, Source: source})
		}
	}
	// The signed template retains the resolver. A local publication on a
	// different interface has no DNS rules or resolver transition to install.
	if resolver := model.DNSResolver; resolver != nil && old.Program.DNS == nil &&
		!slices.ContainsFunc(model.Sources, func(source domain.OPNsensePolicySource) bool { return source.Device == resolver.IngressDevice }) {
		model.DNSResolver = nil
	}
	program, err := CompileOPNsensePolicyProgram(model.TenantID, policy, model)
	if err != nil {
		return nil, err
	}
	model.Egresses = slices.DeleteFunc(slices.Clone(model.Egresses), func(exit domain.OPNsensePolicyEgress) bool {
		return !slices.ContainsFunc(program.Rules, func(r domain.OPNsensePolicyRule) bool { return r.EgressID == exit.ID })
	})
	if _, err := CompileOPNsensePolicyProgram(model.TenantID, policy, model); err != nil {
		return nil, hostRouteUnsupported("binding.egressTargets", "selected OPNsense egresses are insufficient for the projected policy")
	}
	return &OPNsenseDevicePolicyPreparation{Prior: old, Model: model}, nil
}

// CompilationInputs checks signed fresh capabilities against the already
// selected model. The caller verifies native agent signature and atomic
// baseline/provenance pins before promoting these inputs.
func (p DevicePolicyPreparation) CompilationInputs(baseline domain.CompilationInputs, fresh []byte) (domain.CompilationInputs, error) {
	var empty domain.CompilationInputs
	raw, _ := json.Marshal(baseline)
	if p.BaselineDigest != policyDigest(raw) || baseline.Generation == math.MaxUint64 || !p.onePlatform() {
		return empty, domain.ErrRoleBindingFacts
	}
	accepted := false
	if p.Linux != nil {
		observed, err := readLinuxDevicePolicyCapabilities(p.Scope.TenantID, domain.Snapshot{Content: fresh})
		accepted = err == nil && validPathDigest(observed.ProgramDigest) &&
			observed.WithdrawalOf == p.Linux.WithdrawalOf && sameLinuxDeviceTemplate(observed, *p.Linux)
	} else if p.OpenWrt != nil {
		var c OpenWrtPolicyCapabilities
		if decodeCanonicalArtifact(fresh, &c) && validOpenWrtPolicyCapabilities(p.Scope.TenantID, c) {
			want := p.OpenWrt.Model
			want.ForwardingBaseDigest = c.Model.ForwardingBaseDigest
			want.ClassifierBaseDigest = c.Model.ClassifierBaseDigest
			prior := p.OpenWrt.Prior
			accepted = reflect.DeepEqual(want, c.Model) &&
				reflect.DeepEqual(p.OpenWrt.Candidate.Paths, c.Preparation.Candidate.Paths) &&
				p.OpenWrt.Candidate.NamespaceDevice == c.Preparation.Candidate.NamespaceDevice && p.OpenWrt.Candidate.NamespaceInode == c.Preparation.Candidate.NamespaceInode &&
				c.Preparation.Expected.NetworkDigest == prior.Expected.NetworkDigest && c.Preparation.Expected.FirewallDigest == prior.Expected.FirewallDigest &&
				c.Preparation.Expected.JumpDigest == prior.Expected.JumpDigest && c.Preparation.ClassifierJumpDigest == prior.ClassifierJumpDigest &&
				(c.Preparation.Expected.DefinitionsDigest == prior.Expected.DefinitionsDigest || c.Preparation.Expected.DefinitionsDigest == prior.CandidateDefinitionsDigest)
			if want.RemovalOf != "" {
				accepted = accepted && len(prior.Candidate.Program.Routing.ManagedSources) != 0 &&
					want.RemovalOf == OpenWrtPolicyProgramDigest(prior.Candidate.Program) &&
					c.Preparation.Expected.DefinitionsDigest == prior.CandidateDefinitionsDigest
			}
		}
	} else {
		var c OPNsensePolicyCapabilities
		prior := p.OPNsense.Prior
		accepted = decodeCanonicalArtifact(fresh, &c) && c.SchemaVersion == OPNsensePolicyCapabilitiesSchema && ValidOPNsensePolicyPreparation(c.Preparation) &&
			reflect.DeepEqual(p.OPNsense.Model, c.Preparation.Program.Model) && c.Preparation.ExternalModelDigest == prior.ExternalModelDigest &&
			c.Preparation.NativeUnmanagedDigest == prior.NativeUnmanagedDigest &&
			(c.Preparation.GroupBeforeDigest == prior.GroupBeforeDigest || c.Preparation.GroupBeforeDigest == prior.CandidateGroupDigest)
		if p.OPNsense.Model.RemovalOf != "" {
			accepted = accepted && c.Preparation.Removal.AnchorRow == p.OPNsense.RemovalAnchor &&
				reflect.DeepEqual(c.Preparation.Removal.Predecessor, prior.Program) && c.Preparation.GroupBeforeDigest == prior.CandidateGroupDigest
		}
	}
	if !accepted {
		return empty, domain.ErrPolicyPreparation
	}
	baseline.Generation++
	baseline.Inventory = p.Inventory
	baseline.Capabilities = domain.Snapshot{Kind: domain.SnapshotCapabilities, Version: p.Intent.Version, Digest: policyDigest(fresh), Content: slices.Clone(fresh)}
	version, err := ReleaseCompilerVersion(baseline.Capabilities)
	if err != nil {
		return empty, err
	}
	if _, _, err := CompileArtifact(p.Scope.TenantID, version, []domain.Snapshot{p.Intent, baseline.Inventory, baseline.Capabilities, baseline.Sources}); err != nil {
		return empty, err
	}
	return baseline, nil
}

func (p DevicePolicyPreparation) onePlatform() bool {
	n := 0
	for _, exists := range []bool{p.OpenWrt != nil, p.OPNsense != nil, p.Linux != nil} {
		if exists {
			n++
		}
	}
	return n == 1
}

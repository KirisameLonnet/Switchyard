package compiler

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"
	"strconv"

	"switchyard/internal/domain"
)

const RoleBindingReleaseSchema = "switchyard.role-binding-release.v1"
const LinuxRoleBindingReleaseCompiler = "switchyard.role-binding-linux.release.v1"
const BindingFilterConnectionEffect = "filter-existing-and-new-traffic-without-clearing-connection-state"
const BindingRemovalConnectionEffect = "return-to-native-filtering-without-clearing-connection-state"

type RoleBindingReleaseIR struct {
	ResourceID              string                                `json:"resourceId"`
	Revision                uint64                                `json:"revision"`
	InputGeneration         uint64                                `json:"inputGeneration"`
	CompilationInputsSHA256 string                                `json:"compilationInputsSha256"`
	Assignment              domain.RoleBindingAggregateAssignment `json:"assignment"`
	NativeInterface         string                                `json:"nativeInterface"`
	SourceFamilies          []netip.Prefix                        `json:"sourceFamilies"`
	AllowedScope            domain.LinuxBlockScope                `json:"allowedScope"`
	BindingJSON             []byte                                `json:"bindingJson"`
	Binding                 domain.RoleBindingIntent              `json:"binding"`
	Baseline                *domain.RoleBindingVersion            `json:"baseline,omitempty"`
	Policy                  *domain.SnapshotRef                   `json:"policy,omitempty"`
	PolicyKind              string                                `json:"policyKind,omitempty"`
	ConnectionEffect        string                                `json:"connectionEffect"`
}

type RoleBindingCompilation struct {
	SchemaVersion string                  `json:"schemaVersion"`
	Inputs        domain.SnapshotManifest `json:"inputs"`
	IR            RoleBindingReleaseIR    `json:"ir"`
	NativePlans   []LinuxBlockNativePlan  `json:"nativePlans"`
	Steps         []domain.NativePlanStep `json:"steps"`
	PlanHash      string                  `json:"planHash"`
}

func bindingBytesDigest(value []byte) string {
	sum := sha256.Sum256(value)
	return hex.EncodeToString(sum[:])
}

func RoleBindingPolicySnapshotVersion(reference domain.RoleBindingPolicy) string {
	return "policy-" + bindingBytesDigest([]byte(reference.ResourceID)) + "." + strconv.FormatUint(reference.Revision, 10)
}

func bindingIntentVersion(resource string, revision, generation uint64) string {
	return "binding-" + bindingBytesDigest([]byte(resource)) + "." + strconv.FormatUint(revision, 10) + "." + strconv.FormatUint(generation, 10)
}

func bindingScope(management domain.RoleBindingManagement) (domain.LinuxBlockScope, error) {
	return (domain.LinuxBlockScope{SchemaVersion: domain.LinuxBlockScopeVersion, InternetDestinations: management.InternetDestinations, InternalDestinations: management.InternalDestinations, ManagementDestinations: management.ManagementDestinations}).Canonical()
}

func scopeContained(prefix netip.Prefix, set []netip.Prefix) bool {
	return domain.PrefixesCoverAddressRange(set, prefix.Addr(), domain.LastPrefixAddress(prefix))
}

func checkBindingManagement(binding domain.RoleBindingIntent, ir RoleBindingReleaseIR) error {
	if !binding.Managed {
		return nil
	}
	m := binding.Management
	if m == nil || m.Visibility != domain.SubjectAggregate || m.Interface != ir.Assignment.Interface || m.ConfirmationRevision != ir.Assignment.ConfirmationRevision {
		return CompileDiagnostic{Code: "ambiguous-identity", Field: "binding.management", Details: "the request must use the exact confirmed aggregate assignment"}
	}
	protected := append(slices.Clone(m.InternalDestinations), m.ManagementDestinations...)
	for _, set := range [][]netip.Prefix{ir.AllowedScope.InternalDestinations, ir.AllowedScope.ManagementDestinations} {
		for _, prefix := range set {
			if !scopeContained(prefix, protected) {
				return CompileDiagnostic{Code: "ownership-conflict", Field: "binding.management", Details: "the binding cannot remove a protected native destination"}
			}
		}
	}
	for _, prefix := range m.InternetDestinations {
		if !scopeContained(prefix, ir.AllowedScope.InternetDestinations) {
			return CompileDiagnostic{Code: "ownership-conflict", Field: "binding.management.internetDestinations", Details: "requested destinations exceed the registered management boundary"}
		}
		if !slices.ContainsFunc(ir.SourceFamilies, func(source netip.Prefix) bool { return source.Addr().BitLen() == prefix.Addr().BitLen() }) {
			return CompileDiagnostic{Code: "unsupported-capability", Field: "binding.management.internetDestinations", Details: "requested address family has no registered aggregate classifier"}
		}
	}
	return nil
}

func allBlockPolicy(policy domain.ResolvedPolicy) bool {
	return policy.Policy.Default != nil && policy.Policy.Default.Kind == domain.ActionBlock && !slices.ContainsFunc(policy.Policy.Rules, func(rule domain.Rule) bool { return rule.Action.Kind != domain.ActionBlock })
}

// CompileRoleBindingRelease combines exact binding bytes, the immutable policy
// version and operator-owned inputs. It never reads authority or native state;
// the caller must pin these facts, both authorizations and the baseline in its
// final transaction. All input bytes must remain unchanged during this call.
func CompileRoleBindingRelease(inputs domain.CompilationInputs, revision uint64, candidate []byte, baseline *domain.RoleBindingVersion, policy *domain.Snapshot) ([]byte, string, error) {
	if revision == 0 || len(candidate) == 0 || len(candidate) > MaxIntentSnapshotBytes {
		return nil, "", ErrCompile
	}
	facts, err := ReadLinuxAggregateBindingInputs(inputs)
	if err != nil {
		return nil, "", err
	}
	inputBytes, err := json.Marshal(inputs)
	if err != nil {
		return nil, "", ErrCompile
	}
	binding, err := ParseRoleBindingIntent(inputs.TenantID, candidate)
	if err != nil || binding.Subject != facts.Assignment.Subject {
		return nil, "", domain.ErrRoleBinding
	}
	if _, err := domain.AssessRoleBindingChange(baseline, revision-1, binding); err != nil {
		return nil, "", err
	}
	if !binding.Managed && baseline == nil {
		return nil, "", domain.ErrRoleBindingRevision
	}
	ir := RoleBindingReleaseIR{ResourceID: inputs.ResourceID, Revision: revision, InputGeneration: inputs.Generation, CompilationInputsSHA256: bindingBytesDigest(inputBytes), Assignment: facts.Assignment, NativeInterface: facts.NativeInterface, SourceFamilies: slices.Clone(facts.Sources), AllowedScope: facts.AllowedScope, BindingJSON: slices.Clone(candidate), Binding: binding}
	slices.SortFunc(ir.SourceFamilies, func(a, b netip.Prefix) int { return compareSourcePrefix(a, b) })
	if baseline != nil {
		copy := *baseline
		copy.Intent, err = baseline.Intent.Canonical()
		if err != nil {
			return nil, "", err
		}
		ir.Baseline = &copy
	}
	if err := checkBindingManagement(binding, ir); err != nil {
		return nil, "", err
	}
	program := facts.Lease
	program.Drop = []domain.LinuxForwardBlock{}
	if binding.Managed {
		if inputs.RoleBindingRemovalOnly {
			return nil, "", CompileDiagnostic{Code: "unsupported-capability", Field: "compilationInputs.roleBindingRemovalOnly", Details: "removal-only inputs cannot install a managed binding"}
		}
		if policy == nil || policy.Kind != domain.SnapshotIntent || policy.Version != RoleBindingPolicySnapshotVersion(*binding.Policy) || policy.Digest != binding.Policy.Digest || bindingBytesDigest(policy.Content) != binding.Policy.Digest {
			return nil, "", domain.ErrRoleBindingFacts
		}
		copy := *policy
		copy.Content = slices.Clone(policy.Content)
		ir.Policy = &domain.SnapshotRef{Kind: copy.Kind, Version: copy.Version, Digest: copy.Digest}
		pins, err := readCompileRuleSources(inputs.TenantID, inputs.Sources)
		if err != nil {
			return nil, "", err
		}
		analysis, err := analyzeIntentSnapshot(inputs.TenantID, copy, pins)
		if err != nil {
			return nil, "", err
		}
		if !allBlockPolicy(analysis.Resolved) {
			return nil, "", CompileDiagnostic{Code: "unsupported-capability", Field: "binding.policy", Details: "this native binding compiler supports all-block policy packages only"}
		}
		ir.PolicyKind = "all-block"
		ir.ConnectionEffect = BindingFilterConnectionEffect
		scope, err := bindingScope(*binding.Management)
		if err != nil {
			return nil, "", err
		}
		program.Scope = &scope
		for _, source := range ir.SourceFamilies {
			program.Drop = append(program.Drop, domain.LinuxForwardBlock{SubjectID: binding.Subject.SubjectID, Interface: facts.NativeInterface, Source: source})
		}
	} else {
		if policy != nil {
			return nil, "", domain.ErrRoleBinding
		}
		program.Removal = &domain.LinuxBindingRemoval{SchemaVersion: domain.LinuxBindingRemovalVersion, ResourceID: inputs.ResourceID}
		ir.ConnectionEffect = BindingRemovalConnectionEffect
	}
	batch, err := RenderLinuxBlockNFT(program)
	if err != nil {
		return nil, "", CompileDiagnostic{Code: "unsupported-capability", Field: "binding.management", Details: "native destination expansion exceeds the supported rule shape or bound"}
	}
	manifest, err := BuildSnapshotManifest(LinuxRoleBindingReleaseCompiler, []domain.Snapshot{
		{Kind: domain.SnapshotIntent, Version: bindingIntentVersion(inputs.ResourceID, revision, inputs.Generation), Digest: bindingBytesDigest(candidate), Content: candidate}, inputs.Inventory, inputs.Capabilities, inputs.Sources,
	})
	if err != nil {
		return nil, "", err
	}
	native := LinuxBlockNativePlan{Program: program, NFTBatch: batch}
	step, err := roleBindingNativeStep(native, inputs.ResourceID, binding.Managed)
	if err != nil {
		return nil, "", err
	}
	irBytes, err := json.Marshal(ir)
	if err != nil {
		return nil, "", err
	}
	identity, err := BindNativePlan(inputs.TenantID, manifest, irBytes, []domain.NativePlanStep{step})
	if err != nil {
		return nil, "", err
	}
	compilation := RoleBindingCompilation{SchemaVersion: RoleBindingReleaseSchema, Inputs: manifest, IR: ir, NativePlans: []LinuxBlockNativePlan{native}, Steps: identity.Steps, PlanHash: identity.Hash}
	raw, err := json.Marshal(compilation)
	if err != nil || len(raw) > maxPlanIRBytes {
		return nil, "", ErrCompile
	}
	return raw, identity.Hash, nil
}

func roleBindingNativeStep(plan LinuxBlockNativePlan, resource string, managed bool) (domain.NativePlanStep, error) {
	var empty domain.NativePlanStep
	p := plan.Program
	if !domain.IsRoleBindingResourceID(resource) || p.LeaseID != resource || !validPlanID(p.NodeID) || !validPlanID(p.NetworkNamespaceID) || !validPlanID(p.NFTVersion) || !validPathDigest(p.ExpectedBaseDigest) {
		return empty, ErrInvalidPlan
	}
	if managed && (p.Scope == nil || p.Removal != nil) || !managed && (p.Removal == nil || p.Removal.ResourceID != resource) {
		return empty, ErrInvalidPlan
	}
	canonical, err := RenderLinuxBlockNFT(p)
	var compact bytes.Buffer
	if err != nil || json.Compact(&compact, plan.NFTBatch) != nil || !bytes.Equal(canonical, compact.Bytes()) {
		return empty, ErrInvalidPlan
	}
	encoded, err := json.Marshal(plan)
	if err != nil {
		return empty, ErrInvalidPlan
	}
	stage := domain.ProtectIngress
	if !managed {
		stage = domain.UnmanageIngress
	}
	id := bindingBytesDigest([]byte("switchyard/role-binding-native/v1\x00" + resource + "\x00" + p.NodeID + "\x00" + p.NetworkNamespaceID))
	return domain.NativePlanStep{ID: id, NodeID: p.NodeID, Stage: stage, ArtifactDigest: bindingBytesDigest(encoded)}, nil
}

// VerifyRoleBindingRelease requires an independently authorized hash. Binding
// releases deliberately use a different envelope from initial-block permits.
func VerifyRoleBindingRelease(raw []byte, tenant, resource, expectedHash string) (RoleBindingCompilation, error) {
	var result RoleBindingCompilation
	if len(raw) == 0 || len(raw) > maxPlanIRBytes || !decodeCanonicalArtifact(raw, &result) || result.SchemaVersion != RoleBindingReleaseSchema || result.Inputs.CompilerVersion != LinuxRoleBindingReleaseCompiler || result.PlanHash != expectedHash || !validPathDigest(expectedHash) || len(result.NativePlans) != 1 {
		return RoleBindingCompilation{}, ErrInvalidPlan
	}
	ir := result.IR
	binding, err := ParseRoleBindingIntent(tenant, ir.BindingJSON)
	if err != nil || !reflect.DeepEqual(binding, ir.Binding) || ir.ResourceID != resource || resource != domain.RoleBindingResourceID(binding.Subject) || ir.Revision == 0 || ir.InputGeneration == 0 || !validPathDigest(ir.CompilationInputsSHA256) || !ir.Assignment.Valid() || ir.Assignment.Subject != binding.Subject || ir.Assignment.Interface.Source.Kind != domain.InventoryLinuxNetlink || !validLinuxInterface(ir.NativeInterface) || !ir.AllowedScope.Valid() {
		return RoleBindingCompilation{}, ErrInvalidPlan
	}
	if _, err := domain.AssessRoleBindingChange(ir.Baseline, ir.Revision-1, binding); err != nil || !binding.Managed && ir.Baseline == nil {
		return RoleBindingCompilation{}, ErrInvalidPlan
	}
	if len(ir.SourceFamilies) == 0 || len(ir.SourceFamilies) > 2 {
		return RoleBindingCompilation{}, ErrInvalidPlan
	}
	for index, prefix := range ir.SourceFamilies {
		if !prefix.IsValid() || prefix != prefix.Masked() || !validAddress(prefix.Addr()) || prefix.Bits() != 0 || index > 0 && compareSourcePrefix(ir.SourceFamilies[index-1], prefix) >= 0 || index > 0 && ir.SourceFamilies[index-1].Addr().BitLen() == prefix.Addr().BitLen() {
			return RoleBindingCompilation{}, ErrInvalidPlan
		}
	}
	if err := checkBindingManagement(binding, ir); err != nil {
		return RoleBindingCompilation{}, ErrInvalidPlan
	}
	p := result.NativePlans[0].Program
	if p.NodeID != binding.Subject.NodeID || p.NetworkNamespaceID != ir.Assignment.Interface.Scope.NamespaceID {
		return RoleBindingCompilation{}, ErrInvalidPlan
	}
	if binding.Managed {
		if ir.Policy == nil || ir.PolicyKind != "all-block" || ir.Policy.Kind != domain.SnapshotIntent || ir.Policy.Version != RoleBindingPolicySnapshotVersion(*binding.Policy) || ir.Policy.Digest != binding.Policy.Digest || len(p.Drop) != len(ir.SourceFamilies) || ir.ConnectionEffect != BindingFilterConnectionEffect {
			return RoleBindingCompilation{}, ErrInvalidPlan
		}
		scope, err := bindingScope(*binding.Management)
		if err != nil || p.Scope == nil || !reflect.DeepEqual(scope, *p.Scope) {
			return RoleBindingCompilation{}, ErrInvalidPlan
		}
		for index, rule := range p.Drop {
			if rule.SubjectID != binding.Subject.SubjectID || rule.Interface != ir.NativeInterface || rule.Source != ir.SourceFamilies[index] {
				return RoleBindingCompilation{}, ErrInvalidPlan
			}
		}
	} else if ir.Policy != nil || ir.PolicyKind != "" || ir.ConnectionEffect != BindingRemovalConnectionEffect {
		return RoleBindingCompilation{}, ErrInvalidPlan
	}
	var intentRef domain.SnapshotRef
	for _, ref := range result.Inputs.Snapshots {
		if ref.Kind == domain.SnapshotIntent {
			intentRef = ref
		}
	}
	if intentRef.Digest != bindingBytesDigest(ir.BindingJSON) || intentRef.Version != bindingIntentVersion(resource, ir.Revision, ir.InputGeneration) {
		return RoleBindingCompilation{}, ErrInvalidPlan
	}
	step, err := roleBindingNativeStep(result.NativePlans[0], resource, binding.Managed)
	if err != nil {
		return RoleBindingCompilation{}, ErrInvalidPlan
	}
	irBytes, err := json.Marshal(ir)
	if err != nil {
		return RoleBindingCompilation{}, ErrInvalidPlan
	}
	identity, err := BindNativePlan(tenant, result.Inputs, irBytes, []domain.NativePlanStep{step})
	if err != nil || identity.Hash != expectedHash || !sameNativeSteps(identity.Steps, result.Steps) {
		return RoleBindingCompilation{}, ErrInvalidPlan
	}
	return result, nil
}

package compiler

import (
	"cmp"
	"encoding/json"
	"errors"
	"math"
	"net/netip"
	"slices"
	"strings"

	"switchyard/internal/domain"
)

// DevicePolicyBinding contains a persisted binding and the facts frozen for
// compilation. NativeDevice and Sources come from the exact authorized
// observation for Version.Intent.Management.Interface. Callers must check its
// signature, freshness, confirmation and equal node revision before use.
type DevicePolicyBinding struct {
	Version            domain.RoleBindingVersion
	NativeDevice       string
	NativeInterfaceKey string
	Sources            []netip.Prefix
	Policy             domain.Snapshot
	RuleSources        *domain.Snapshot
	ObjectLibraries    []domain.ObjectLibraryReference
	EgressTargets      []domain.EgressTargetReference
	RegisteredEgresses []domain.DevicePolicyEgressResolution
}

// DevicePolicyRole describes one active role and its immutable inputs. The
// role's pinned policy identifies its original bytes, including rule order.
type DevicePolicyRole struct {
	Version            domain.RoleBindingVersion             `json:"version"`
	NativeDevice       string                                `json:"nativeDevice"`
	NativeInterfaceKey string                                `json:"nativeInterfaceKey,omitempty"`
	Sources            []netip.Prefix                        `json:"sources"`
	Policy             domain.SnapshotRef                    `json:"policy"`
	RuleSources        *domain.SnapshotRef                   `json:"ruleSources,omitempty"`
	ObjectLibraries    []domain.ObjectLibraryReference       `json:"objectLibraries,omitempty"`
	EgressTargets      []domain.EgressTargetReference        `json:"egressTargets,omitempty"`
	RegisteredEgresses []domain.DevicePolicyEgressResolution `json:"registeredEgresses,omitempty"`
}

// DevicePolicyManifest is desired state, without a native plan, installation
// receipt or claim about path availability.
type DevicePolicyManifest struct {
	Scope        domain.NodeRecoveryScope `json:"scope"`
	Destinations *domain.LinuxBlockScope  `json:"destinations,omitempty"`
	Roles        []DevicePolicyRole       `json:"roles"`
}

type DevicePolicyDeployment struct {
	manifest DevicePolicyManifest
	policies map[string]domain.Policy
}

// Manifest returns an independent copy of the canonical desired state.
func (d DevicePolicyDeployment) Manifest() DevicePolicyManifest {
	out := d.manifest
	if d.manifest.Destinations != nil {
		scope, _ := d.manifest.Destinations.Canonical()
		out.Destinations = &scope
	}
	out.Roles = make([]DevicePolicyRole, len(d.manifest.Roles))
	for i, role := range d.manifest.Roles {
		role.Version.Intent, _ = role.Version.Intent.Canonical()
		role.Sources = slices.Clone(role.Sources)
		role.ObjectLibraries = slices.Clone(role.ObjectLibraries)
		role.EgressTargets = slices.Clone(role.EgressTargets)
		role.RegisteredEgresses = domain.CloneDevicePolicyEgresses(role.RegisteredEgresses)
		if role.RuleSources != nil {
			ref := *role.RuleSources
			role.RuleSources = &ref
		}
		out.Roles[i] = role
	}
	return out
}

// Digest identifies the exact desired set and its pinned inputs. Native
// preparation must still bind the selected deployment and existing lease.
func (d DevicePolicyDeployment) Digest() string {
	raw, _ := json.Marshal(d.manifest)
	return policyDigest(raw)
}

type devicePolicyClassifier struct {
	device string
	source netip.Prefix
}

// ComposeDevicePolicyDeployment applies a single successor to a complete
// node snapshot. Persisted unbound versions may be supplied as tombstones to
// check rebind revisions. Unbinding omits only that subject from desired
// state; releasing the last native lease is a separate owned operation.
func ComposeDevicePolicyDeployment(scope domain.NodeRecoveryScope, current []DevicePolicyBinding, replacement *DevicePolicyBinding) (DevicePolicyDeployment, error) {
	var empty DevicePolicyDeployment
	if !validPlanID(scope.TenantID) || !validPlanID(scope.NodeID) || !validPlanID(scope.NamespaceID) {
		return empty, domain.ErrRoleBinding
	}
	desired := make(map[domain.RoleBindingSubject]DevicePolicyBinding, len(current))
	for _, binding := range current {
		if err := checkDevicePolicyVersion(scope, binding.Version); err != nil {
			return empty, err
		}
		subject := binding.Version.Intent.Subject
		if _, exists := desired[subject]; exists {
			return empty, devicePolicyAmbiguous("binding.subject", "multiple versions of one device are present")
		}
		desired[subject] = binding
	}
	if replacement != nil {
		if err := checkDevicePolicyVersion(scope, replacement.Version); err != nil {
			return empty, err
		}
		subject := replacement.Version.Intent.Subject
		before := desired[subject].Version
		if before.Revision == math.MaxUint64 || replacement.Version.Revision != before.Revision+1 || !replacement.Version.Intent.Managed && !before.Intent.Managed {
			return empty, domain.ErrRoleBindingRevision
		}
		desired[subject] = *replacement
	}

	deployment := DevicePolicyDeployment{
		manifest: DevicePolicyManifest{Scope: scope, Roles: []DevicePolicyRole{}},
		policies: make(map[string]domain.Policy, len(desired)),
	}
	subjects := make([]domain.RoleBindingSubject, 0, len(desired))
	for subject := range desired {
		subjects = append(subjects, subject)
	}
	slices.SortFunc(subjects, compareDevicePolicySubjects)

	classifiers := make(map[devicePolicyClassifier]struct{})
	for _, subject := range subjects {
		binding := desired[subject]
		if !binding.Version.Intent.Managed {
			continue
		}
		role, policy, err := freezeDevicePolicyRole(scope.TenantID, binding)
		if err != nil {
			return empty, err
		}
		placement, err := bindingScope(*role.Version.Intent.Management)
		if err != nil {
			return empty, err
		}
		if deployment.manifest.Destinations == nil {
			deployment.manifest.Destinations = &placement
		} else if !sameDevicePolicyScope(*deployment.manifest.Destinations, placement) {
			return empty, hostRouteUnsupported("binding.management", "individual destination ownership boundaries differ within the node deployment")
		}
		for _, source := range role.Sources {
			classifier := devicePolicyClassifier{role.NativeDevice, source}
			if _, exists := classifiers[classifier]; exists {
				return empty, devicePolicyAmbiguous("inventory.ingress.sources", "more than one role claims the same host address on a native interface")
			}
			classifiers[classifier] = struct{}{}
		}
		deployment.manifest.Roles = append(deployment.manifest.Roles, role)
		deployment.policies[domain.RoleBindingResourceID(subject)] = policy
	}
	return deployment, nil
}

func checkDevicePolicyVersion(scope domain.NodeRecoveryScope, version domain.RoleBindingVersion) error {
	intent := version.Intent
	digest, err := intent.Digest()
	if err != nil || version.Revision == 0 || version.Digest != digest || intent.Subject.TenantID != scope.TenantID || intent.Subject.NodeID != scope.NodeID {
		return domain.ErrRoleBinding
	}
	if intent.Managed && intent.Management.Interface.Scope.NodeRecoveryScope != scope {
		return domain.ErrRoleBinding
	}
	return nil
}

func freezeDevicePolicyRole(tenant string, binding DevicePolicyBinding) (DevicePolicyRole, domain.Policy, error) {
	var empty DevicePolicyRole
	var noPolicy domain.Policy
	intent, err := binding.Version.Intent.Canonical()
	if err != nil {
		return empty, noPolicy, err
	}
	if intent.Management.Visibility != domain.SubjectIndividual || !validLinuxInterface(binding.NativeDevice) || len(binding.Sources) == 0 || binding.NativeInterfaceKey != "" && !validPlanID(binding.NativeInterfaceKey) {
		return empty, noPolicy, devicePolicyAmbiguous("inventory.ingress", "confirmed individual device and its exact native interface are required")
	}
	sources := slices.Clone(binding.Sources)
	for _, source := range sources {
		if !routeHost(source) {
			return empty, noPolicy, devicePolicyAmbiguous("inventory.ingress.sources", "only individual IPv4 or IPv6 host addresses can identify a device")
		}
	}
	slices.SortFunc(sources, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })

	if binding.Policy.Kind != domain.SnapshotIntent || binding.Policy.Version != RoleBindingPolicySnapshotVersion(*intent.Policy) || binding.Policy.Digest != intent.Policy.Digest {
		return empty, noPolicy, CompileDiagnostic{Code: "stale-input", Field: "binding.policy", Details: "policy snapshot does not match the immutable binding reference"}
	}
	var pins []domain.IPRuleSourceVersion
	var ruleSources *domain.SnapshotRef
	if snapshot := binding.RuleSources; snapshot != nil {
		if snapshot.Kind != domain.SnapshotSources || snapshot.Version == "" || policyDigest(snapshot.Content) != snapshot.Digest {
			return empty, noPolicy, CompileDiagnostic{Code: "stale-input", Field: "sources", Details: "rule-source snapshot integrity check failed"}
		}
		pins, err = readCompileRuleSources(tenant, *snapshot)
		if err != nil {
			return empty, noPolicy, err
		}
		ruleSources = &domain.SnapshotRef{Kind: snapshot.Kind, Version: snapshot.Version, Digest: snapshot.Digest}
	}
	analysis, err := analyzePolicyDraftSnapshot(tenant, binding.Policy, pins)
	if err != nil {
		return empty, noPolicy, err
	}
	if err := ValidateDNSPolicyTarget(analysis, string(intent.Management.Interface.Source.Kind), intent.Subject.NodeID); err != nil {
		return empty, noPolicy, err
	}
	libraries := slices.Clone(binding.ObjectLibraries)
	slices.SortFunc(libraries, func(a, b domain.ObjectLibraryReference) int { return strings.Compare(a.LibraryID, b.LibraryID) })
	for i, ref := range libraries {
		if !ref.Valid() || ref.TenantID != tenant || i > 0 && ref.LibraryID == libraries[i-1].LibraryID {
			return empty, noPolicy, CompileDiagnostic{Code: "stale-input", Field: "binding.objectLibraries", Details: "invalid or repeated pinned object library"}
		}
	}
	for _, use := range analysis.ServiceGroups {
		ref := use.Reference()
		if !slices.Contains(libraries, ref) {
			libraries = append(libraries, ref)
		}
	}
	if len(analysis.ServiceGroups) != 0 {
		slices.SortFunc(libraries, func(a, b domain.ObjectLibraryReference) int {
			return cmp.Or(strings.Compare(a.LibraryID, b.LibraryID), cmp.Compare(a.Revision, b.Revision), strings.Compare(a.Digest, b.Digest))
		})
	}
	targets := slices.Clone(binding.EgressTargets)
	slices.SortFunc(targets, func(a, b domain.EgressTargetReference) int { return strings.Compare(a.EgressID, b.EgressID) })
	for i, ref := range targets {
		if !ref.Valid() || ref.TenantID != tenant || i > 0 && ref.EgressID == targets[i-1].EgressID {
			return empty, noPolicy, CompileDiagnostic{Code: "stale-input", Field: "binding.egressTargets", Details: "invalid or repeated pinned egress target"}
		}
	}

	version := binding.Version
	version.Intent = intent
	registered := domain.CloneDevicePolicyEgresses(binding.RegisteredEgresses)
	resolved, err := resolveDevicePolicyEgressIDs(intent.Management.Interface.Scope.NodeRecoveryScope, analysis.Resolved.Policy, registered)
	if err != nil {
		return empty, noPolicy, err
	}
	return DevicePolicyRole{
		Version: version, NativeDevice: binding.NativeDevice, NativeInterfaceKey: binding.NativeInterfaceKey,
		Sources: sources, Policy: analysis.Input, RuleSources: ruleSources, ObjectLibraries: libraries, EgressTargets: targets, RegisteredEgresses: registered,
	}, resolved, nil
}

func compareDevicePolicySubjects(a, b domain.RoleBindingSubject) int {
	if n := strings.Compare(a.IngressPointID, b.IngressPointID); n != 0 {
		return n
	}
	return strings.Compare(a.SubjectID, b.SubjectID)
}

func sameDevicePolicyScope(a, b domain.LinuxBlockScope) bool {
	return a.SchemaVersion == b.SchemaVersion &&
		slices.Equal(a.InternetDestinations, b.InternetDestinations) &&
		slices.Equal(a.InternalDestinations, b.InternalDestinations) &&
		slices.Equal(a.ManagementDestinations, b.ManagementDestinations)
}

func devicePolicyAmbiguous(field, details string) CompileDiagnostic {
	return CompileDiagnostic{Code: "ambiguous-identity", Field: field, Details: details}
}

// ErrDevicePolicyRemovalRequired directs callers with an existing owned lease
// to its native removal operation when no role remains in desired state.
var ErrDevicePolicyRemovalRequired = errors.New("empty device policy requires owned native removal")

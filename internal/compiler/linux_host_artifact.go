package compiler

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"

	"switchyard/internal/domain"
)

// LinuxHostNodeArtifact contains one node's program and the digests needed
// to reconstruct the complete PlanHash without delivering other programs.
type LinuxHostNodeArtifact struct {
	Inputs   domain.SnapshotManifest `json:"inputs"`
	IRDigest string                  `json:"irSha256"`
	Steps    []domain.NativePlanStep `json:"steps"`
	Plan     LinuxHostNativePlan     `json:"plan"`
}

// VerifyLinuxHostArtifact reconstructs the complete publication and selects
// one namespace. The caller supplies the independently authorized hash.
func VerifyLinuxHostArtifact(raw []byte, tenant, node, namespace, authorizedHash string) (LinuxHostNodeArtifact, error) {
	var empty LinuxHostNodeArtifact
	if !validPlanID(node) || !validPlanID(namespace) {
		return empty, ErrInvalidPlan
	}
	if isMixedRouteArtifact(raw) {
		release, irDigest, err := verifyMixedRouteArtifact(raw, tenant, authorizedHash)
		if err != nil {
			return empty, err
		}
		for _, plan := range release.Linux {
			if plan.Program.NodeID == node && plan.Program.NamespaceID == namespace {
				return LinuxHostNodeArtifact{Inputs: release.Inputs, IRDigest: irDigest, Steps: release.Steps, Plan: plan}, nil
			}
		}
		return empty, ErrInvalidPlan
	}
	candidate, irDigest, err := verifyLinuxHostRelease(raw, tenant, authorizedHash)
	if err != nil {
		return empty, err
	}
	for _, plan := range candidate.NativePlans {
		if plan.Program.NodeID == node && plan.Program.NamespaceID == namespace {
			return LinuxHostNodeArtifact{Inputs: candidate.Inputs, IRDigest: irDigest, Steps: candidate.Steps, Plan: plan}, nil
		}
	}
	return empty, ErrInvalidPlan
}

// LinuxHostReleaseScopes identifies the expected installation scopes of an
// independently authorized release. It reconstructs and checks PlanHash before
// returning any scope.
func LinuxHostReleaseScopes(raw []byte, tenant, authorizedHash string) ([]domain.NodeRecoveryScope, error) {
	plans, err := LinuxHostReleasePlans(raw, tenant, authorizedHash)
	if err != nil {
		return nil, err
	}
	scopes := make([]domain.NodeRecoveryScope, 0, len(plans))
	for _, plan := range plans {
		scopes = append(scopes, domain.NodeRecoveryScope{TenantID: tenant, NodeID: plan.Program.NodeID, NamespaceID: plan.Program.NamespaceID})
	}
	return scopes, nil
}

// LinuxHostReleasePlans returns the scoped programs of a verified release.
func LinuxHostReleasePlans(raw []byte, tenant, authorizedHash string) ([]LinuxHostNativePlan, error) {
	candidate, _, err := verifyLinuxHostRelease(raw, tenant, authorizedHash)
	return candidate.NativePlans, err
}

func verifyLinuxHostRelease(raw []byte, tenant, authorizedHash string) (LinuxHostCompilation, string, error) {
	var candidate LinuxHostCompilation
	var empty LinuxHostCompilation
	if len(raw) > maxPlanIRBytes || !validPathDigest(authorizedHash) ||
		!decodeCanonicalArtifact(raw, &candidate) || !IsLinuxHostPlan(candidate.SchemaVersion) || candidate.PlanHash != authorizedHash ||
		candidate.IR.TenantID != tenant || len(candidate.NativePlans) == 0 || len(candidate.NativePlans) > maxPlanSteps/4 ||
		(candidate.SchemaVersion == LinuxExistingNATPlanSchema) != (candidate.Inputs.CompilerVersion == LinuxExistingNATReleaseCompiler) ||
		(candidate.SchemaVersion == LinuxWireGuardPlanSchema) != (candidate.Inputs.CompilerVersion == LinuxWireGuardReleaseCompiler) ||
		(candidate.SchemaVersion == LinuxWireGuardRangePlanSchema) != (candidate.Inputs.CompilerVersion == LinuxWireGuardRangeReleaseCompiler) ||
		(candidate.SchemaVersion == LinuxSelectorPlanSchema) != (candidate.Inputs.CompilerVersion == LinuxSelectorReleaseCompiler) ||
		candidate.IR.Policy.Default == nil {
		return empty, "", ErrInvalidPlan
	}
	sourceCount := 0
	managed := make(map[string]bool, len(candidate.NativePlans))
	for _, row := range candidate.NativePlans {
		managed[row.Program.NodeID] = true
		sourceCount += len(row.Program.ManagedSources)
	}
	policy, err := loadHostRoutePolicy(candidate.IR.Policy, sourceCount, candidate.SchemaVersion)
	if err != nil {
		return empty, "", ErrInvalidPlan
	}
	steps := make([]domain.NativePlanStep, 0, len(candidate.NativePlans)*4)
	closed := slices.Clone(candidate.NativePlans)
	if err := closeHostDependencies(closed); err != nil {
		return empty, "", ErrInvalidPlan
	}
	translations := make(map[netip.Addr]hostNATSource)
	for i, row := range candidate.NativePlans {
		if !slices.Equal(row.PrerequisiteScopes, closed[i].PrerequisiteScopes) {
			return empty, "", ErrInvalidPlan
		}
		p := row.Program
		scoped, err := checkedHostNodeProgram(row, tenant)
		if err != nil {
			return empty, "", err
		}
		if !verifyHostNodeFlows(policy, row) {
			return empty, "", ErrInvalidPlan
		}
		for _, snat := range row.ExistingSNAT {
			route := p.Routes[snat.RouteIndex]
			source := hostNATSource{compileNodeScope{p.NodeID, p.NamespaceID}, route.SubjectID, route.Ingress, route.Source}
			if managed[snat.NodeID] || !pinHostSNATSource(translations, snat.Translated, source) {
				return empty, "", ErrInvalidPlan
			}
		}
		steps = append(steps, scoped...)
	}
	ir, err := json.Marshal(candidate.IR)
	if err != nil {
		return empty, "", ErrInvalidPlan
	}
	digest := sha256.Sum256(ir)
	irDigest := hex.EncodeToString(digest[:])
	identity, err := bindNativePlanDigest(tenant, candidate.Inputs, irDigest, steps)
	if err != nil || identity.Hash != authorizedHash || !sameNativeSteps(identity.Steps, candidate.Steps) {
		return empty, "", ErrInvalidPlan
	}
	return candidate, irDigest, nil
}

func verifyHostNodeFlows(policy hostRoutePolicy, row LinuxHostNativePlan) bool {
	p := row.Program
	for _, source := range p.ManagedSources {
		if !supportedRoutedSource(source.Source, policy.schema) {
			return false
		}
	}
	flows, err := policy.flows(p.ManagedSources)
	if err != nil {
		return false
	}
	switch {
	case supportsHostSelectors(policy.schema):
		// A selector version keeps every candidate selectable, so availability
		// never blocks one. The published groups carry the candidate set and
		// verifyHostSelectors proves each route follows its initial position.
		if !validHostEgressCapabilities(row.EgressAvailability, policy.schema) ||
			!slices.IsSortedFunc(row.EgressAvailability, compareHostEgress) {
			return false
		}
		verified, groups, blocked, err := applyHostSelectors(flows, row.EgressAvailability)
		if err != nil || !slices.EqualFunc(blocked, p.UnavailableEgresses, func(a, b domain.LinuxUnavailableEgress) bool {
			return reflect.DeepEqual(a, b)
		}) || !slices.EqualFunc(groups, p.Selectors, func(a, b domain.LinuxSelectorGroup) bool {
			return reflect.DeepEqual(a, b)
		}) {
			return false
		}
		// Every published route is one narrowed flow; a flow whose whole group
		// is unavailable contributes no route at all.
		flows = verified
	case supportsHostEgressChoices(policy.schema):
		var valid bool
		flows, valid = verifyHostEgressChoices(row, flows, policy.schema)
		if !valid {
			return false
		}
	default:
		if len(row.EgressAvailability) != 0 || len(p.UnavailableEgresses) != 0 {
			return false
		}
	}
	if !verifyHostSelectors(row, flows, policy.schema) {
		return false
	}
	if len(flows) != len(p.Routes) {
		return false
	}
	for i, flow := range flows {
		route := p.Routes[i]
		if route.SubjectID != flow.subject || route.RuleID != flow.rule || route.EgressID != flow.egress ||
			route.Ingress != flow.ingress || route.Source != flow.source || route.SourceLast != flow.sourceLast ||
			route.Destination != flow.destination || route.DestinationLast != flow.destinationLast ||
			!reflect.DeepEqual(route.Transport, flow.transport) {
			return false
		}
	}
	if len(row.ExistingSNAT) != 0 && !supportsExistingNAT(policy.schema) ||
		hostPlanHasWireGuard(row) && !supportsWireGuard(policy.schema) ||
		hostPlanHasWireGuardRange(row) && policy.schema != LinuxWireGuardRangePlanSchema && policy.schema != LinuxSelectorPlanSchema {
		return false
	}
	return true
}

func VerifyLinuxHostNodeArtifact(candidate LinuxHostNodeArtifact, tenant, node, namespace, authorizedHash string) error {
	p := candidate.Plan.Program
	version := candidate.Inputs.CompilerVersion
	mixed := version == MixedRouteReleaseCompiler
	if p.NodeID != node || p.NamespaceID != namespace || !validPathDigest(authorizedHash) {
		return ErrInvalidPlan
	}
	if !mixed && (len(candidate.Plan.ExistingSNAT) != 0 && version != LinuxExistingNATReleaseCompiler &&
		!isWireGuardCompiler(version) || hostPlanHasWireGuard(candidate.Plan) && !isWireGuardCompiler(version) ||
		hostPlanHasWireGuardRange(candidate.Plan) && version != LinuxWireGuardRangeReleaseCompiler && version != LinuxSelectorReleaseCompiler) {
		return ErrInvalidPlan
	}
	identity, err := bindNativePlanDigest(tenant, candidate.Inputs, candidate.IRDigest, candidate.Steps)
	if err != nil || identity.Hash != authorizedHash || !sameNativeSteps(identity.Steps, candidate.Steps) {
		return ErrInvalidPlan
	}
	if err := checkHostNativeProgram(candidate.Plan, tenant); err != nil {
		return err
	}
	var steps []domain.NativePlanStep
	if mixed {
		steps, err = bindHostPlanWithPrerequisites(candidate.Plan, mixedRouteActivationFromSteps(identity.Steps))
	} else {
		steps, err = bindHostPlan(candidate.Plan)
	}
	if err != nil {
		return err
	}
	return verifyScopedRouteSteps(steps, identity.Steps)
}

func hostPlanHasWireGuard(plan LinuxHostNativePlan) bool {
	return slices.ContainsFunc(plan.Program.Routes, func(r domain.LinuxRouteSelection) bool { return r.WireGuard != nil }) ||
		slices.ContainsFunc(plan.EgressAvailability, func(e hostEgressCapability) bool { return e.WireGuard != nil })
}

func hostPlanHasWireGuardRange(plan LinuxHostNativePlan) bool {
	return slices.ContainsFunc(plan.Program.Routes, func(route domain.LinuxRouteSelection) bool { return route.WireGuardPrefix.IsValid() })
}

func checkedHostNodeProgram(row LinuxHostNativePlan, tenant string) ([]domain.NativePlanStep, error) {
	if err := checkHostNativeProgram(row, tenant); err != nil {
		return nil, err
	}
	return bindHostPlan(row)
}

func checkHostNativeProgram(row LinuxHostNativePlan, tenant string) error {
	p := row.Program
	if p.DevicePolicy != nil || !validPlanID(p.NodeID) || !validPlanID(p.NamespaceID) || !validPlanID(p.NFTVersion) || len(row.Paths) != len(p.Routes) || !validHostSNATs(row) ||
		!LinuxSelectorValid(p) || !hostRoutesFollowSelectors(p) ||
		slices.ContainsFunc(p.Routes, func(route domain.LinuxRouteSelection) bool { return route.DNSSet != "" }) {
		return ErrInvalidPlan
	}
	forwarding, prerouting, err := RenderLinuxHostRouteNFT(p)
	if err != nil || !bytes.Equal(forwarding, row.ForwardingNFT) || !bytes.Equal(prerouting, row.PreroutingNFT) {
		return ErrInvalidPlan
	}
	for i, path := range row.Paths {
		family := domain.PathIPv4
		if p.Routes[i].Source.Is6() {
			family = domain.PathIPv6
		}
		if path.TenantID != tenant || path.Family != family || path.Forward.Status != domain.PathTraceArrived ||
			path.Return.Status != domain.PathTraceArrived || len(path.Forward.Selections) == 0 || len(path.Return.Selections) == 0 {
			return ErrInvalidPlan
		}
	}
	return nil
}

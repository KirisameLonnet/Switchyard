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
		candidate.IR.Policy.Default == nil {
		return empty, "", ErrInvalidPlan
	}
	sourceCount := 0
	managed := make(map[string]bool, len(candidate.NativePlans))
	for _, row := range candidate.NativePlans {
		managed[row.Program.NodeID] = true
		sourceCount += len(row.Program.ManagedSources)
		for _, source := range row.Program.ManagedSources {
			if !supportedRoutedSource(source.Source, candidate.SchemaVersion) {
				return empty, "", ErrInvalidPlan
			}
		}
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
		flows, err := policy.flows(p.ManagedSources)
		if err != nil {
			return empty, "", ErrInvalidPlan
		}
		if supportsHostEgressChoices(candidate.SchemaVersion) {
			var valid bool
			flows, valid = verifyHostEgressChoices(row, flows, candidate.SchemaVersion == LinuxWireGuardPlanSchema)
			if !valid {
				return empty, "", ErrInvalidPlan
			}
		} else if len(row.EgressAvailability) != 0 || len(p.UnavailableEgresses) != 0 {
			return empty, "", ErrInvalidPlan
		}
		if len(flows) != len(p.Routes) {
			return empty, "", ErrInvalidPlan
		}
		for i, flow := range flows {
			route := p.Routes[i]
			if route.SubjectID != flow.subject || route.RuleID != flow.rule || route.EgressID != flow.egress ||
				route.Ingress != flow.ingress || route.Source != flow.source || route.SourceLast != flow.sourceLast ||
				route.Destination != flow.destination || route.DestinationLast != flow.destinationLast ||
				!reflect.DeepEqual(route.Transport, flow.transport) {
				return empty, "", ErrInvalidPlan
			}
		}
		if len(row.ExistingSNAT) != 0 && !supportsExistingNAT(candidate.SchemaVersion) ||
			hostPlanHasWireGuard(row) && candidate.SchemaVersion != LinuxWireGuardPlanSchema {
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

func VerifyLinuxHostNodeArtifact(candidate LinuxHostNodeArtifact, tenant, node, namespace, authorizedHash string) error {
	p := candidate.Plan.Program
	if p.NodeID != node || p.NamespaceID != namespace || !validPathDigest(authorizedHash) ||
		len(candidate.Plan.ExistingSNAT) != 0 && candidate.Inputs.CompilerVersion != LinuxExistingNATReleaseCompiler &&
			candidate.Inputs.CompilerVersion != LinuxWireGuardReleaseCompiler ||
		hostPlanHasWireGuard(candidate.Plan) && candidate.Inputs.CompilerVersion != LinuxWireGuardReleaseCompiler {
		return ErrInvalidPlan
	}
	identity, err := bindNativePlanDigest(tenant, candidate.Inputs, candidate.IRDigest, candidate.Steps)
	if err != nil || identity.Hash != authorizedHash || !sameNativeSteps(identity.Steps, candidate.Steps) {
		return ErrInvalidPlan
	}
	steps, err := checkedHostNodeProgram(candidate.Plan, tenant)
	if err != nil {
		return err
	}
	for _, step := range steps {
		slices.Sort(step.Prerequisites)
		index := slices.IndexFunc(identity.Steps, func(full domain.NativePlanStep) bool { return full.ID == step.ID })
		if index < 0 || !sameNativeStep(identity.Steps[index], step) {
			return ErrInvalidPlan
		}
	}
	return nil
}

func hostPlanHasWireGuard(plan LinuxHostNativePlan) bool {
	return slices.ContainsFunc(plan.Program.Routes, func(r domain.LinuxRouteSelection) bool { return r.WireGuard != nil }) ||
		slices.ContainsFunc(plan.EgressAvailability, func(e hostEgressCapability) bool { return e.WireGuard != nil })
}

func checkedHostNodeProgram(row LinuxHostNativePlan, tenant string) ([]domain.NativePlanStep, error) {
	p := row.Program
	if !validPlanID(p.NodeID) || !validPlanID(p.NamespaceID) || !validPlanID(p.NFTVersion) || len(row.Paths) != len(p.Routes) || !validHostSNATs(row) {
		return nil, ErrInvalidPlan
	}
	forwarding, prerouting, err := RenderLinuxHostRouteNFT(p)
	if err != nil || !bytes.Equal(forwarding, row.ForwardingNFT) || !bytes.Equal(prerouting, row.PreroutingNFT) {
		return nil, ErrInvalidPlan
	}
	for i, path := range row.Paths {
		family := domain.PathIPv4
		if p.Routes[i].Source.Is6() {
			family = domain.PathIPv6
		}
		if path.TenantID != tenant || path.Family != family || path.Forward.Status != domain.PathTraceArrived ||
			path.Return.Status != domain.PathTraceArrived || len(path.Forward.Selections) == 0 || len(path.Return.Selections) == 0 {
			return nil, ErrInvalidPlan
		}
	}
	return bindHostPlan(row)
}

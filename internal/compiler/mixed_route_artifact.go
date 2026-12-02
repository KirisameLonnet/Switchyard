package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"

	"switchyard/internal/domain"
)

type RoutePlatform string

const (
	RoutePlatformLinux    RoutePlatform = "linux"
	RoutePlatformOPNsense RoutePlatform = "opnsense"
	RoutePlatformOpenWrt  RoutePlatform = "openwrt"
)

type RouteScopePlatform struct {
	Scope    RouteScope
	Platform RoutePlatform
}

// MixedRouteReleasePlans verifies a publication before exposing its programs.
func MixedRouteReleasePlans(raw []byte, tenant, hash string) ([]LinuxHostNativePlan, []OPNsenseNativePlan, error) {
	release, _, err := verifyMixedRouteArtifact(raw, tenant, hash)
	return release.Linux, release.OPNsense, err
}

// MixedRoutePrerequisites reads the platform of each prerequisite from the
// supplied activation proof. Callers must verify that proof against PlanHash.
func MixedRoutePrerequisites(scopes []RouteScope, steps []domain.NativePlanStep) ([]RouteScopePlatform, error) {
	activation := mixedRouteActivationFromSteps(steps)
	resolved := make([]RouteScopePlatform, 0, len(scopes))
	for _, scope := range scopes {
		platform := RoutePlatformOPNsense
		switch activation(scope) {
		case hostStepID(scope, domain.ActivateIngress):
			platform = RoutePlatformLinux
		case opnsenseStepID(scope, domain.ActivateIngress):
		default:
			return nil, ErrInvalidPlan
		}
		resolved = append(resolved, RouteScopePlatform{Scope: scope, Platform: platform})
	}
	return resolved, nil
}

func isMixedRouteArtifact(raw []byte) bool {
	var header struct {
		SchemaVersion string `json:"schemaVersion"`
	}
	return len(raw) <= maxPlanIRBytes && json.Unmarshal(raw, &header) == nil && header.SchemaVersion == MixedRoutePlanSchema
}

func verifyMixedRouteArtifact(raw []byte, tenant, authorizedHash string) (mixedRouteCompilation, string, error) {
	var candidate, empty mixedRouteCompilation
	if len(raw) > maxPlanIRBytes || !validPathDigest(authorizedHash) || !decodeCanonicalArtifact(raw, &candidate) ||
		candidate.SchemaVersion != MixedRoutePlanSchema || candidate.Inputs.CompilerVersion != MixedRouteReleaseCompiler || len(candidate.IR.Mesh) != 0 ||
		candidate.IR.Policy.TenantID != tenant || candidate.IR.Policy.Policy.Default == nil ||
		candidate.IR.Policy.Policy.Default.Kind != domain.ActionBlock || !IsLinuxHostPlan(candidate.IR.LinuxPlanSchema) ||
		candidate.PlanHash != authorizedHash || len(candidate.Linux) == 0 || len(candidate.OPNsense) == 0 ||
		len(candidate.Linux)+len(candidate.OPNsense) > maxPlanSteps/4 {
		return empty, "", ErrInvalidPlan
	}
	if err := checkMixedRoutePlans(candidate, tenant); err != nil {
		return empty, "", err
	}
	steps, err := mixedRouteSteps(candidate.Linux, candidate.OPNsense)
	if err != nil {
		return empty, "", err
	}
	ir, err := json.Marshal(candidate.IR)
	if err != nil {
		return empty, "", ErrInvalidPlan
	}
	sum := sha256.Sum256(ir)
	irDigest := hex.EncodeToString(sum[:])
	identity, err := bindNativePlanDigest(tenant, candidate.Inputs, irDigest, steps)
	if err != nil || identity.Hash != authorizedHash || !sameNativeSteps(identity.Steps, candidate.Steps) {
		return empty, "", ErrInvalidPlan
	}
	return candidate, irDigest, nil
}

func checkMixedRoutePlans(release mixedRouteCompilation, tenant string) error {
	dependencies := make(map[RouteScope][]RouteScope, len(release.Linux)+len(release.OPNsense))
	managed := make(map[string]bool)
	sourceCount := 0
	for i, plan := range release.Linux {
		scope := plan.scope()
		if i > 0 && compareHostScopes(release.Linux[i-1].scope(), scope) >= 0 || checkHostNativeProgram(plan, tenant) != nil {
			return ErrInvalidPlan
		}
		managed[scope.NodeID] = true
		dependencies[scope] = plan.PrerequisiteScopes
		sourceCount += len(plan.Program.ManagedSources)
	}
	pfClassCount := 0
	for i, plan := range release.OPNsense {
		if i > 0 && release.OPNsense[i-1].NodeID >= plan.NodeID || managed[plan.NodeID] || !validMixedPFProgram(plan, tenant) ||
			!verifyMixedPFFlows(release.IR.Policy.Policy, plan, &pfClassCount) {
			return ErrInvalidPlan
		}
		managed[plan.NodeID] = true
		dependencies[plan.scope()] = plan.PrerequisiteScopes
	}
	closed, err := closeRouteDependencies(dependencies)
	if err != nil {
		return ErrInvalidPlan
	}
	for scope, prerequisites := range dependencies {
		if !slices.Equal(prerequisites, closed[scope]) {
			return ErrInvalidPlan
		}
	}
	policy, err := loadHostRoutePolicy(release.IR.Policy.Policy, sourceCount, release.IR.LinuxPlanSchema)
	if err != nil {
		return ErrInvalidPlan
	}
	translations := make(map[netip.Addr]hostNATSource)
	for _, plan := range release.Linux {
		if !verifyHostNodeFlows(policy, plan) {
			return ErrInvalidPlan
		}
		for _, snat := range plan.ExistingSNAT {
			route := plan.Program.Routes[snat.RouteIndex]
			scope := compileNodeScope{plan.Program.NodeID, plan.Program.NamespaceID}
			source := hostNATSource{scope, route.SubjectID, route.Ingress, route.Source}
			if managed[snat.NodeID] || !pinHostSNATSource(translations, snat.Translated, source) {
				return ErrInvalidPlan
			}
		}
	}
	return nil
}

func validMixedPFProgram(plan OPNsenseNativePlan, tenant string) bool {
	if !validPlanID(plan.NodeID) || !validPlanID(plan.NamespaceID) || len(plan.ManagedIngress) == 0 || len(plan.Routes) == 0 {
		return false
	}
	ingress := make([]domain.LinuxForwardBlock, 0, len(plan.ManagedIngress))
	for i, row := range plan.ManagedIngress {
		if !validPlanID(row.SubjectID) || !validLinuxInterface(row.Device) || !validAddress(row.Source) ||
			i > 0 && comparePFIngress(plan.ManagedIngress[i-1], row) >= 0 {
			return false
		}
		ingress = append(ingress, domain.LinuxForwardBlock{SubjectID: row.SubjectID, Interface: row.Device,
			Source: netip.PrefixFrom(row.Source, row.Source.BitLen())})
	}
	node := opnsenseNodeCapability{NodeID: plan.NodeID, NamespaceID: plan.NamespaceID, OwnerTenant: tenant}
	for i, route := range plan.Routes {
		if !validPlanID(route.SubjectID) || !validPlanID(route.RuleID) || len(route.Candidates) == 0 {
			return false
		}
		position := route.Candidates[0].Evidence.PFRulePosition
		if i > 0 && plan.Routes[i-1].Candidates[0].Evidence.PFRulePosition >= position {
			return false
		}
		binding := opnsenseRuleBinding{SubjectID: route.SubjectID}
		for _, candidate := range route.Candidates {
			path := candidate.Path
			family := domain.PathIPv4
			if candidate.Evidence.Rule.Source.Is6() {
				family = domain.PathIPv6
			}
			if candidate.MaxPacketBytes == 0 || path.TenantID != tenant || path.Family != family ||
				path.Forward.Status != domain.PathTraceArrived || path.Return.Status != domain.PathTraceArrived ||
				len(path.Forward.Selections) == 0 || len(path.Return.Selections) == 0 {
				return false
			}
			binding.Candidates = append(binding.Candidates, opnsenseGatewayCandidate{EgressID: candidate.EgressID, Evidence: candidate.Evidence})
		}
		node.Rules = append(node.Rules, binding)
	}
	_, err := indexOPNsenseRules(node, ingress)
	return err == nil
}

func verifyMixedPFFlows(policy domain.Policy, plan OPNsenseNativePlan, classCount *int) bool {
	bindings := make(map[opnsenseSelector]OPNsensePlannedRoute, len(plan.Routes))
	for _, route := range plan.Routes {
		bindings[selectorForPFRule(route.SubjectID, route.Candidates[0].Evidence.Rule)] = route
	}
	for _, ingress := range plan.ManagedIngress {
		before := len(bindings)
		classes, err := ClassifyPolicyTraffic(policy, netip.PrefixFrom(ingress.Source, ingress.Source.BitLen()))
		*classCount += len(classes)
		if err != nil || *classCount > maxImpactClasses {
			return false
		}
		for _, class := range classes {
			if class.Action == nil {
				return false
			}
			if class.Action.Kind == domain.ActionBlock {
				continue
			}
			selector, exact := opnsenseClassSelector(ingress.Device, ingress.SubjectID, class)
			route, exists := bindings[selector]
			egresses := slices.Concat([]string{class.Action.Egress}, class.Action.Alternatives)
			if !exact || !exists || class.RuleID != route.RuleID || !slices.EqualFunc(egresses, route.Candidates,
				func(egress string, candidate OPNsensePlannedGateway) bool { return egress == candidate.EgressID }) {
				return false
			}
			delete(bindings, selector)
		}
		if len(bindings) == before {
			return false
		}
	}
	return len(bindings) == 0
}

// mixedRouteActivationFromSteps binds each prerequisite scope to the single
// activation step that runs it, so a plan cannot claim one step for two
// platforms.
func mixedRouteActivationFromSteps(steps []domain.NativePlanStep) func(RouteScope) string {
	activations := make(map[string]string)
	for _, step := range steps {
		if step.Stage == domain.ActivateIngress {
			activations[step.ID] = step.NodeID
		}
	}
	return func(scope RouteScope) string {
		linux := hostStepID(scope, domain.ActivateIngress)
		pf := opnsenseStepID(scope, domain.ActivateIngress)
		hasLinux := activations[linux] == scope.NodeID
		hasPF := activations[pf] == scope.NodeID
		if hasLinux == hasPF {
			return ""
		}
		if hasLinux {
			return linux
		}
		return pf
	}
}

func verifyScopedRouteSteps(scoped, full []domain.NativePlanStep) error {
	for _, step := range scoped {
		slices.Sort(step.Prerequisites)
		index := slices.IndexFunc(full, func(row domain.NativePlanStep) bool { return row.ID == step.ID })
		if index < 0 || !sameNativeStep(full[index], step) {
			return ErrInvalidPlan
		}
	}
	return nil
}

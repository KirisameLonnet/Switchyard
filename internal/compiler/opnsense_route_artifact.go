package compiler

import (
	"encoding/json"

	"switchyard/internal/domain"
)

// VerifyOPNsenseRouteArtifact checks the independently authorized release
// hash and selects one exact node scope. It leaves live PF validation to
// the installer.
func VerifyOPNsenseRouteArtifact(raw []byte, tenant, node, namespace, authorizedHash string) (OPNsenseNativePlan, error) {
	var empty OPNsenseNativePlan
	var release OPNsenseRouteCompilation
	if len(raw) == 0 || len(raw) > maxPlanIRBytes || !validPathDigest(authorizedHash) ||
		!validPlanID(node) || !validPlanID(namespace) || !decodeCanonicalArtifact(raw, &release) ||
		release.SchemaVersion != OPNsenseRoutePlanSchema || release.Inputs.CompilerVersion != OPNsenseRouteReleaseCompiler ||
		release.IR.TenantID != tenant || release.IR.Policy.Default == nil || release.IR.Policy.Default.Kind != domain.ActionBlock ||
		release.PlanHash != authorizedHash || len(release.NativePlans) == 0 || len(release.NativePlans) > maxPlanSteps/4 {
		return empty, ErrInvalidPlan
	}
	steps := make([]domain.NativePlanStep, 0, len(release.NativePlans)*4)
	selected := -1
	for i, plan := range release.NativePlans {
		if !validPlanID(plan.NodeID) || !validPlanID(plan.NamespaceID) ||
			i > 0 && release.NativePlans[i-1].NodeID >= plan.NodeID || len(plan.ManagedIngress) == 0 || len(plan.Routes) == 0 {
			return empty, ErrInvalidPlan
		}
		proof, err := bindOPNsensePlan(plan)
		if err != nil {
			return empty, ErrInvalidPlan
		}
		steps = append(steps, proof...)
		if plan.NodeID == node && plan.NamespaceID == namespace {
			selected = i
		}
	}
	ir, err := json.Marshal(release.IR)
	if err != nil || selected < 0 {
		return empty, ErrInvalidPlan
	}
	identity, err := BindNativePlan(tenant, release.Inputs, ir, steps)
	if err != nil || identity.Hash != authorizedHash || !sameNativeSteps(identity.Steps, release.Steps) {
		return empty, ErrInvalidPlan
	}
	return release.NativePlans[selected], nil
}

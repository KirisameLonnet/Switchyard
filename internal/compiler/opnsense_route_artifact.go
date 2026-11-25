package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"

	"switchyard/internal/domain"
)

// OPNsenseNodeArtifact carries one PF scope and the proof of its contribution
// to the authorized global PlanHash.
type OPNsenseNodeArtifact struct {
	Inputs   domain.SnapshotManifest `json:"inputs"`
	IRDigest string                  `json:"irSha256"`
	Steps    []domain.NativePlanStep `json:"steps"`
	Plan     OPNsenseNativePlan      `json:"plan"`
}

// VerifyOPNsenseRouteArtifact checks the independently authorized release
// hash and selects one exact node scope. It leaves live PF validation to
// the installer.
func VerifyOPNsenseRouteArtifact(raw []byte, tenant, node, namespace, authorizedHash string) (OPNsenseNativePlan, error) {
	projected, err := ProjectOPNsenseRouteArtifact(raw, tenant, node, namespace, authorizedHash)
	return projected.Plan, err
}

func ProjectOPNsenseRouteArtifact(raw []byte, tenant, node, namespace, authorizedHash string) (OPNsenseNodeArtifact, error) {
	var empty OPNsenseNodeArtifact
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
			i > 0 && release.NativePlans[i-1].NodeID >= plan.NodeID || len(plan.ManagedIngress) == 0 || len(plan.Routes) == 0 ||
			len(plan.PrerequisiteScopes) != 0 {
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
	sum := sha256.Sum256(ir)
	irDigest := hex.EncodeToString(sum[:])
	identity, err := bindNativePlanDigest(tenant, release.Inputs, irDigest, steps)
	if err != nil || identity.Hash != authorizedHash || !sameNativeSteps(identity.Steps, release.Steps) {
		return empty, ErrInvalidPlan
	}
	return OPNsenseNodeArtifact{Inputs: release.Inputs, IRDigest: irDigest, Steps: release.Steps, Plan: release.NativePlans[selected]}, nil
}

func VerifyOPNsenseNodeArtifact(candidate OPNsenseNodeArtifact, tenant, node, namespace, authorizedHash string) error {
	plan := candidate.Plan
	if !validPlanID(node) || !validPlanID(namespace) || plan.NodeID != node || plan.NamespaceID != namespace ||
		candidate.Inputs.CompilerVersion != OPNsenseRouteReleaseCompiler || len(plan.ManagedIngress) == 0 || len(plan.Routes) == 0 ||
		len(plan.PrerequisiteScopes) != 0 {
		return ErrInvalidPlan
	}
	identity, err := bindNativePlanDigest(tenant, candidate.Inputs, candidate.IRDigest, candidate.Steps)
	if err != nil || identity.Hash != authorizedHash || !sameNativeSteps(identity.Steps, candidate.Steps) {
		return ErrInvalidPlan
	}
	steps, err := bindOPNsensePlan(plan)
	if err != nil {
		return err
	}
	for _, step := range steps {
		slices.Sort(step.Prerequisites)
		index := slices.IndexFunc(identity.Steps, func(row domain.NativePlanStep) bool { return row.ID == step.ID })
		if index < 0 || !sameNativeStep(identity.Steps[index], step) {
			return ErrInvalidPlan
		}
	}
	return nil
}

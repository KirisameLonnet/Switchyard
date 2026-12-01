package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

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
	if !validPlanID(node) || !validPlanID(namespace) {
		return empty, ErrInvalidPlan
	}
	if isMixedRouteArtifact(raw) {
		release, irDigest, err := verifyMixedRouteArtifact(raw, tenant, authorizedHash)
		if err != nil {
			return empty, err
		}
		for _, plan := range release.OPNsense {
			if plan.NodeID == node && plan.NamespaceID == namespace {
				return OPNsenseNodeArtifact{Inputs: release.Inputs, IRDigest: irDigest, Steps: release.Steps, Plan: plan}, nil
			}
		}
		return empty, ErrInvalidPlan
	}
	release, irDigest, err := verifyOPNsenseRouteRelease(raw, tenant, authorizedHash)
	if err != nil {
		return empty, err
	}
	for _, plan := range release.NativePlans {
		if plan.NodeID == node && plan.NamespaceID == namespace {
			return OPNsenseNodeArtifact{Inputs: release.Inputs, IRDigest: irDigest, Steps: release.Steps, Plan: plan}, nil
		}
	}
	return empty, ErrInvalidPlan
}

func OPNsenseRouteReleaseScopes(raw []byte, tenant, authorizedHash string) ([]domain.NodeRecoveryScope, error) {
	plans, err := OPNsenseRouteReleasePlans(raw, tenant, authorizedHash)
	if err != nil {
		return nil, err
	}
	scopes := make([]domain.NodeRecoveryScope, 0, len(plans))
	for _, plan := range plans {
		scopes = append(scopes, domain.NodeRecoveryScope{TenantID: tenant, NodeID: plan.NodeID, NamespaceID: plan.NamespaceID})
	}
	return scopes, nil
}

func OPNsenseRouteReleasePlans(raw []byte, tenant, authorizedHash string) ([]OPNsenseNativePlan, error) {
	release, _, err := verifyOPNsenseRouteRelease(raw, tenant, authorizedHash)
	return release.NativePlans, err
}

func verifyOPNsenseRouteRelease(raw []byte, tenant, authorizedHash string) (OPNsenseRouteCompilation, string, error) {
	var empty OPNsenseRouteCompilation
	var release OPNsenseRouteCompilation
	var header struct {
		SchemaVersion string `json:"schemaVersion"`
	}
	if json.Unmarshal(raw, &header) == nil && header.SchemaVersion == OPNsensePolicyReleaseSchema {
		return verifyOPNsensePolicyRelease(raw, tenant, authorizedHash)
	}
	if len(raw) == 0 || len(raw) > maxPlanIRBytes || !validPathDigest(authorizedHash) ||
		!decodeCanonicalArtifact(raw, &release) ||
		release.SchemaVersion != OPNsenseRoutePlanSchema || release.Inputs.CompilerVersion != OPNsenseRouteReleaseCompiler ||
		release.IR.TenantID != tenant || release.IR.Policy.Default == nil || release.IR.Policy.Default.Kind != domain.ActionBlock ||
		release.PlanHash != authorizedHash || len(release.NativePlans) == 0 || len(release.NativePlans) > maxPlanSteps/4 {
		return empty, "", ErrInvalidPlan
	}
	steps := make([]domain.NativePlanStep, 0, len(release.NativePlans)*4)
	for i, plan := range release.NativePlans {
		if !validPlanID(plan.NodeID) || !validPlanID(plan.NamespaceID) ||
			i > 0 && release.NativePlans[i-1].NodeID >= plan.NodeID || len(plan.ManagedIngress) == 0 || len(plan.Routes) == 0 ||
			len(plan.PrerequisiteScopes) != 0 {
			return empty, "", ErrInvalidPlan
		}
		proof, err := bindOPNsensePlan(plan)
		if err != nil {
			return empty, "", ErrInvalidPlan
		}
		steps = append(steps, proof...)
	}
	ir, err := json.Marshal(release.IR)
	if err != nil {
		return empty, "", ErrInvalidPlan
	}
	sum := sha256.Sum256(ir)
	irDigest := hex.EncodeToString(sum[:])
	identity, err := bindNativePlanDigest(tenant, release.Inputs, irDigest, steps)
	if err != nil || identity.Hash != authorizedHash || !sameNativeSteps(identity.Steps, release.Steps) {
		return empty, "", ErrInvalidPlan
	}
	return release, irDigest, nil
}

func VerifyOPNsenseNodeArtifact(candidate OPNsenseNodeArtifact, tenant, node, namespace, authorizedHash string) error {
	plan := candidate.Plan
	if candidate.Inputs.CompilerVersion == OPNsensePolicyReleaseCompiler {
		if plan.NodeID != node || plan.NamespaceID != namespace || !validOPNsensePolicyPlan(plan, tenant) {
			return ErrInvalidPlan
		}
		steps, err := opnsensePolicySteps(*plan.Policy)
		if err != nil {
			return err
		}
		id, err := bindNativePlanDigest(tenant, candidate.Inputs, candidate.IRDigest, steps)
		if err != nil || id.Hash != authorizedHash || !sameNativeSteps(id.Steps, candidate.Steps) {
			return ErrInvalidPlan
		}
		return nil
	}
	mixed := candidate.Inputs.CompilerVersion == MixedRouteReleaseCompiler
	if !validPlanID(node) || !validPlanID(namespace) || plan.NodeID != node || plan.NamespaceID != namespace ||
		len(plan.ManagedIngress) == 0 || len(plan.Routes) == 0 {
		return ErrInvalidPlan
	}
	if !mixed && (candidate.Inputs.CompilerVersion != OPNsenseRouteReleaseCompiler || len(plan.PrerequisiteScopes) != 0) ||
		mixed && !validMixedPFProgram(plan, tenant) {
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
	if mixed {
		if err := addRoutePrerequisites(&steps[3], plan.scope(), plan.PrerequisiteScopes, mixedRouteActivationFromSteps(identity.Steps)); err != nil {
			return err
		}
	}
	return verifyScopedRouteSteps(steps, identity.Steps)
}

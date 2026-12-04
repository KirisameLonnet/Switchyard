package compiler

import (
	"encoding/json"

	"switchyard/internal/domain"
)

const PFContinuationLocalReleaseSchema = "switchyard.pf-continuation-local-release.v1"

// PFContinuationLocalRelease records the local public revision with its
// scoped native intent. It carries no standalone installation permit.
type PFContinuationLocalRelease struct {
	SchemaVersion     string                   `json:"schemaVersion"`
	Scope             domain.NodeRecoveryScope `json:"scope"`
	ResourceID        string                   `json:"resourceId"`
	Revision          uint64                   `json:"revision"`
	InputGeneration   uint64                   `json:"inputGeneration"`
	CandidateDigest   string                   `json:"candidateSha256"`
	Mesh              domain.RouteStageRelease `json:"mesh"`
	PredecessorDigest string                   `json:"predecessorSha256"`
	Projection        PFContinuationProjection `json:"projection"`
}

func (r PFContinuationLocalRelease) Encode() ([]byte, string, error) {
	p := r.Projection.Plan.Native.Policy
	if r.SchemaVersion != PFContinuationLocalReleaseSchema || r.Scope.NamespaceID != "root" ||
		r.ResourceID == "" || r.ResourceID != domain.EnrolledPolicyTargetResourceID(r.Scope) || r.Mesh.ResourceID == r.ResourceID ||
		r.Revision == 0 || r.InputGeneration == 0 || !validPathDigest(r.CandidateDigest) || !validPathDigest(r.PredecessorDigest) ||
		p == nil || p.Program.Model.TenantID != r.Scope.TenantID ||
		!validPathDigest(r.Mesh.ArtifactDigest) || !validPathDigest(r.Mesh.PlanHash) || r.Mesh.Revision == 0 ||
		!ValidOPNsensePolicyPreparation(*p) {
		return nil, "", domain.ErrPFContinuationInactive
	}
	step, err := PFContinuationOperation(r.Projection, domain.ActivateIngress)
	if err != nil || step.Local.Identity(r.Scope.TenantID).Scope != r.Scope {
		return nil, "", domain.ErrPFContinuationInactive
	}
	raw, err := json.Marshal(r)
	if err != nil || len(raw) > maxPlanIRBytes {
		return nil, "", ErrInvalidPlan
	}
	return raw, policyDigest(append([]byte("switchyard.pf-continuation-local-release.v1\x00"), raw...)), nil
}

func VerifyPFContinuationLocalRelease(raw []byte, tenant, resource, planHash string) (PFContinuationLocalRelease, error) {
	var result, empty PFContinuationLocalRelease
	if !decodeCanonicalArtifact(raw, &result) || result.Scope.TenantID != tenant || result.ResourceID != resource {
		return empty, ErrInvalidPlan
	}
	_, hash, err := result.Encode()
	if err != nil || hash != planHash {
		return empty, ErrInvalidPlan
	}
	return result, nil
}

// PFContinuationLocalProgram compiles the selected local rules against the
// sealed template. An unbind carries no local rules.
func PFContinuationLocalProgram(p DevicePolicyPreparation, resolved domain.ResolvedPolicy) (*domain.OPNsensePolicyProgram, error) {
	if p.OPNsense == nil || p.OPNsense.Continuation == nil || resolved.TenantID != p.Scope.TenantID {
		return nil, domain.ErrPolicyPreparation
	}
	if p.OPNsense.Model.RemovalOf != "" {
		if len(p.OPNsense.Model.Sources) != 0 || len(resolved.Policy.Rules) != 0 ||
			resolved.Policy.Default == nil || resolved.Policy.Default.Kind != domain.ActionBlock {
			return nil, domain.ErrPolicyPreparation
		}
		return nil, nil
	}
	program, err := CompileOPNsensePolicyProgram(p.Scope.TenantID, resolved.Policy, p.OPNsense.Model)
	if err != nil {
		return nil, err
	}
	return &program, nil
}

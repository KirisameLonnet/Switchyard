package compiler

import (
	"encoding/json"
	"reflect"

	"switchyard/internal/domain"
)

func OPNsenseMeshPreparationCandidate(scope domain.NodeRecoveryScope, input domain.OPNsenseMeshPreparation) ([]byte, error) {
	if !input.ValidFor(scope) || !ValidOPNsensePolicyPreparation(input.Prior) || input.Prior.Program.Model.DNSResolver != nil {
		return nil, domain.ErrPolicyPreparation
	}
	return json.Marshal(input.Prior.Program)
}

func ValidateOPNsenseMeshPreparation(job domain.PolicyPreparationJob, raw []byte) bool {
	if job.OPNsenseMesh == nil {
		return false
	}
	var capability OPNsensePolicyCapabilities
	if !decodeCanonicalArtifact(raw, &capability) || !validMeshPFPreparation(job.Scope.TenantID, capability) {
		return false
	}
	p, old := capability.Preparation, job.OPNsenseMesh.Prior
	return reflect.DeepEqual(p.Program, old.Program) && p.ExternalModelDigest == old.ExternalModelDigest &&
		p.NativeUnmanagedDigest == old.NativeUnmanagedDigest &&
		(p.GroupBeforeDigest == old.CandidateGroupDigest || p.GroupBeforeDigest == old.ProtectionGroupDigest)
}

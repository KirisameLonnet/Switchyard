package compiler

import (
	"crypto/sha256"
	"encoding/hex"

	"switchyard/internal/domain"
)

type RoleBindingPolicyResult struct {
	Disposition domain.RoleBindingDestinationDisposition
	Policy      *domain.RoleBindingPolicy
	Decision    *domain.Decision
}

// EvaluateRoleBindingPolicy selects an immutable policy for one explicitly
// identified local role. The caller must verify the identity and package
// reference's authority; neither this computation nor its availability input
// establishes authentication, ownership, path reachability or installation.
// Content must remain unchanged while the calculation is running.
func EvaluateRoleBindingPolicy(binding domain.RoleBindingIntent, subject domain.RoleBindingSubject, reference domain.RoleBindingPolicy, policy domain.Snapshot, flow domain.Flow, availability map[string]bool) (RoleBindingPolicyResult, error) {
	var empty RoleBindingPolicyResult
	if !validAddress(flow.Source) || !validAddress(flow.Destination) || flow.Source.BitLen() != flow.Destination.BitLen() {
		return empty, domain.ErrRoleBinding
	}
	disposition, err := domain.RoleBindingDestination(binding, subject, flow.Destination)
	if err != nil {
		return empty, err
	}
	if disposition == domain.RoleBindingDestinationNative {
		return RoleBindingPolicyResult{Disposition: disposition}, nil
	}
	if binding.Policy == nil || !reference.Valid() || *binding.Policy != reference || policy.Kind != domain.SnapshotIntent || policy.Digest != reference.Digest {
		return empty, domain.ErrRoleBinding
	}
	sum := sha256.Sum256(policy.Content)
	if hex.EncodeToString(sum[:]) != reference.Digest {
		return empty, domain.ErrRoleBinding
	}
	analysis, err := AnalyzeIntentSnapshot(subject.TenantID, policy)
	if err != nil {
		return empty, err
	}
	decision, err := EvaluatePolicy(analysis.Resolved.Policy, flow, availability)
	if err != nil {
		return empty, err
	}
	copy := reference
	return RoleBindingPolicyResult{Disposition: disposition, Policy: &copy, Decision: &decision}, nil
}

package domain

import (
	"cmp"
	"slices"
)

// DevicePolicyEgressResolution fixes a stable registration version to the
// exact native candidates selected from one verified node template.
type DevicePolicyEgressResolution struct {
	Registration EgressTargetReference       `json:"registration"`
	Interface    InventoryInterfaceReference `json:"interface"`
	PathDigest   string                      `json:"pathSha256"`
	Endpoints    []EgressCandidateReference  `json:"endpoints"`
}

func (r DevicePolicyEgressResolution) Valid(scope NodeRecoveryScope) bool {
	if !r.Registration.Valid() || !IsRegisteredEgressID(r.Registration.EgressID) || r.Registration.TenantID != scope.TenantID ||
		!r.Interface.Valid() || r.Interface.Scope.NodeRecoveryScope != scope || !inventoryDigest(r.PathDigest) {
		return false
	}
	return ValidDevicePolicyEgressEndpoints(r.Endpoints)
}

func ValidDevicePolicyEgressEndpoints(endpoints []EgressCandidateReference) bool {
	if len(endpoints) < 1 || len(endpoints) > 2 {
		return false
	}
	for i, endpoint := range endpoints {
		if !endpoint.Valid() || IsRegisteredEgressID(endpoint.CandidateID) || endpoint.CandidateID != endpoints[0].CandidateID ||
			i > 0 && endpoint.Family <= endpoints[i-1].Family {
			return false
		}
	}
	return true
}

type DevicePolicyRoleEgress struct {
	Subject    RoleBindingSubject           `json:"subject"`
	Resolution DevicePolicyEgressResolution `json:"resolution"`
}

func validWorkspaceEgresses(scope NodeRecoveryScope, roles []RoleBindingVersion, resolved []DevicePolicyRoleEgress) bool {
	managed := map[RoleBindingSubject]bool{}
	for _, role := range roles {
		managed[role.Intent.Subject] = role.Intent.Managed
	}
	for i, egress := range resolved {
		if !managed[egress.Subject] || !egress.Resolution.Valid(scope) ||
			i > 0 && CompareDevicePolicyRoleEgress(resolved[i-1], egress) >= 0 {
			return false
		}
	}
	return true
}

func CompareDevicePolicyRoleEgress(a, b DevicePolicyRoleEgress) int {
	return cmp.Or(cmp.Compare(a.Subject.IngressPointID, b.Subject.IngressPointID), cmp.Compare(a.Subject.SubjectID, b.Subject.SubjectID),
		cmp.Compare(a.Resolution.Registration.EgressID, b.Resolution.Registration.EgressID))
}

func CloneDevicePolicyEgresses(resolved []DevicePolicyEgressResolution) []DevicePolicyEgressResolution {
	out := slices.Clone(resolved)
	for i := range out {
		out[i].Endpoints = slices.Clone(out[i].Endpoints)
	}
	return out
}

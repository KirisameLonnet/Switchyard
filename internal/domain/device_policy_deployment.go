package domain

import (
	"math"
	"slices"
)

const MaxDevicePolicyRolesPerNode = 64

// DevicePolicyDeploymentChange is one successor in the complete node-level
// desired set. The authenticated store allocates the two resulting revisions.
type DevicePolicyDeploymentChange struct {
	Scope                NodeRecoveryScope `json:"scope"`
	ExpectedNodeRevision uint64            `json:"expectedNodeRevision"`
	ExpectedRoleRevision uint64            `json:"expectedRoleRevision"`
	TemplateGeneration   uint64            `json:"templateGeneration,omitempty"`
	Binding              RoleBindingIntent `json:"binding"`
}

func (change DevicePolicyDeploymentChange) Valid() bool {
	in := change.Binding
	return (InventoryObservationScope{NodeRecoveryScope: change.Scope, IngressPointID: in.Subject.IngressPointID}).Valid() &&
		in.Valid() && in.Subject.TenantID == change.Scope.TenantID && in.Subject.NodeID == change.Scope.NodeID &&
		change.ExpectedNodeRevision != math.MaxUint64 && change.ExpectedRoleRevision != math.MaxUint64 &&
		(!in.Managed || in.Management.Visibility == SubjectIndividual && in.Management.Interface.Scope.NodeRecoveryScope == change.Scope)
}

// DevicePolicyWorkspace tracks desired role intent. TargetWorkID ties it to
// the ordinary policy publication without asserting node-side activation.
type DevicePolicyWorkspace struct {
	Scope              NodeRecoveryScope        `json:"scope"`
	PolicyResourceID   string                   `json:"policyResourceId"`
	Revision           uint64                   `json:"revision"`
	TargetRevision     uint64                   `json:"targetRevision"`
	TargetDigest       string                   `json:"targetSha256"`
	TargetWorkID       string                   `json:"targetWorkId"`
	TemplateGeneration uint64                   `json:"templateGeneration"`
	TemplateDigest     string                   `json:"templateSha256"`
	Roles              []RoleBindingVersion     `json:"roles"`
	RegisteredEgresses []DevicePolicyRoleEgress `json:"registeredEgresses,omitempty"`
}

func (record DevicePolicyWorkspace) Valid() bool {
	scope := record.Scope
	if !(InventoryObservationScope{NodeRecoveryScope: scope, IngressPointID: "device-policy"}).Valid() ||
		!ValidPolicyPackageScope(scope.TenantID, record.PolicyResourceID) || record.Revision == 0 || record.TargetRevision == 0 ||
		!proofDigest(record.TargetDigest) || !inventoryID(record.TargetWorkID) || record.TemplateGeneration == 0 ||
		!proofDigest(record.TemplateDigest) || len(record.Roles) == 0 || len(record.Roles) > MaxDevicePolicyRolesPerNode {
		return false
	}
	return slices.IsSortedFunc(record.Roles, CompareDevicePolicyVersions) && validWorkspaceRoles(scope, record.Roles) &&
		validWorkspaceEgresses(scope, record.Roles, record.RegisteredEgresses)
}

func validWorkspaceRoles(scope NodeRecoveryScope, roles []RoleBindingVersion) bool {
	for index, version := range roles {
		in := version.Intent
		matches := in.Subject.TenantID == scope.TenantID && in.Subject.NodeID == scope.NodeID &&
			(!in.Managed || in.Management != nil && in.Management.Visibility == SubjectIndividual && in.Management.Interface.Scope.NodeRecoveryScope == scope)
		digest, err := in.Digest()
		if err != nil || !matches || version.Revision == 0 || version.Digest != digest ||
			index > 0 && in.Subject == roles[index-1].Intent.Subject {
			return false
		}
	}
	return true
}

func CompareDevicePolicyVersions(a, b RoleBindingVersion) int {
	in, next := a.Intent.Subject, b.Intent.Subject
	if in.IngressPointID < next.IngressPointID {
		return -1
	}
	if in.IngressPointID > next.IngressPointID {
		return 1
	}
	if in.SubjectID < next.SubjectID {
		return -1
	}
	if in.SubjectID > next.SubjectID {
		return 1
	}
	return 0
}

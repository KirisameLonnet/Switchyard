package domain

import "slices"

type DevicePolicyRoleChange struct {
	ExpectedRoleRevision uint64            `json:"expectedRoleRevision"`
	Binding              RoleBindingIntent `json:"binding"`
}

// DevicePolicyDeploymentBatch changes several registered roles under one node
// revision. Each row retains its own optimistic role revision.
type DevicePolicyDeploymentBatch struct {
	Scope                NodeRecoveryScope        `json:"scope"`
	ExpectedNodeRevision uint64                   `json:"expectedNodeRevision"`
	TemplateGeneration   uint64                   `json:"templateGeneration,omitempty"`
	Rows                 []DevicePolicyRoleChange `json:"rows"`
}

func (batch DevicePolicyDeploymentBatch) Valid() bool {
	if len(batch.Rows) == 0 || len(batch.Rows) > MaxDevicePolicyRolesPerNode {
		return false
	}
	seen := map[RoleBindingSubject]bool{}
	for _, row := range batch.Rows {
		change := DevicePolicyDeploymentChange{
			Scope: batch.Scope, ExpectedNodeRevision: batch.ExpectedNodeRevision, TemplateGeneration: batch.TemplateGeneration,
			ExpectedRoleRevision: row.ExpectedRoleRevision, Binding: row.Binding,
		}
		if !change.Valid() || seen[row.Binding.Subject] {
			return false
		}
		seen[row.Binding.Subject] = true
	}
	return true
}

func (batch DevicePolicyDeploymentBatch) Canonical() (DevicePolicyDeploymentBatch, error) {
	if !batch.Valid() {
		return DevicePolicyDeploymentBatch{}, ErrRoleBinding
	}
	batch.Rows = slices.Clone(batch.Rows)
	for i, row := range batch.Rows {
		binding, err := row.Binding.Canonical()
		if err != nil {
			return DevicePolicyDeploymentBatch{}, err
		}
		batch.Rows[i].Binding = binding
	}
	slices.SortFunc(batch.Rows, func(a, b DevicePolicyRoleChange) int {
		return CompareDevicePolicyVersions(RoleBindingVersion{Intent: a.Binding}, RoleBindingVersion{Intent: b.Binding})
	})
	return batch, nil
}

func (change DevicePolicyDeploymentChange) Batch() DevicePolicyDeploymentBatch {
	return DevicePolicyDeploymentBatch{Scope: change.Scope, ExpectedNodeRevision: change.ExpectedNodeRevision, TemplateGeneration: change.TemplateGeneration,
		Rows: []DevicePolicyRoleChange{{ExpectedRoleRevision: change.ExpectedRoleRevision, Binding: change.Binding}}}
}

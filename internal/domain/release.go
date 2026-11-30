package domain

// CompilationInputs are the trusted, deployment-supplied observations for
// one resource. Generation increases on each replacement.
type CompilationInputs struct {
	TenantID               string                          `json:"tenantId"`
	ResourceID             string                          `json:"resourceId"`
	Generation             uint64                          `json:"generation"`
	Inventory              Snapshot                        `json:"inventory"`
	Capabilities           Snapshot                        `json:"capabilities"`
	Sources                Snapshot                        `json:"sources"`
	RoleBinding            *RoleBindingAggregateAssignment `json:"roleBinding,omitempty"`
	RoleBindingRemovalOnly bool                            `json:"roleBindingRemovalOnly,omitempty"`
}

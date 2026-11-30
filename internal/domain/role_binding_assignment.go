package domain

const RoleBindingAggregateAssignmentVersion = "switchyard.role-binding-aggregate-assignment.v1"

// RoleBindingAggregateAssignment is an explicit operator declaration that a
// registered role represents an entire native ingress interface. It grants
// no client-level identity or visibility. Current observation, confirmation,
// role registration and the dedicated native lease must be checked together.
type RoleBindingAggregateAssignment struct {
	SchemaVersion        string                      `json:"schemaVersion"`
	Subject              RoleBindingSubject          `json:"subject"`
	Interface            InventoryInterfaceReference `json:"interface"`
	ConfirmationRevision uint64                      `json:"confirmationRevision"`
}

func (a RoleBindingAggregateAssignment) Valid() bool {
	return a.SchemaVersion == RoleBindingAggregateAssignmentVersion && a.Subject.Valid() && a.Interface.Valid() && a.ConfirmationRevision > 0 &&
		a.Interface.Scope.TenantID == a.Subject.TenantID && a.Interface.Scope.NodeID == a.Subject.NodeID && a.Interface.Scope.IngressPointID == a.Subject.IngressPointID
}

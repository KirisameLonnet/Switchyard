package domain

import "math"

const AuthOperationInventoryRenameSubject = "inventory.rename-subject"

type UpdateIngressSubjectAlias struct {
	TenantID         string
	NodeID           string
	SubjectID        string
	Alias            string
	ExpectedRevision uint64
	OperationID      string
}

func (r UpdateIngressSubjectAlias) Valid() bool {
	return inventoryID(r.TenantID) && inventoryID(r.NodeID) && inventoryID(r.SubjectID) &&
		inventoryID(r.OperationID) && inventoryText(r.Alias) && r.ExpectedRevision < math.MaxInt64
}

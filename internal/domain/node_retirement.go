package domain

import "errors"

var (
	ErrNodeRetirementNotFound = errors.New("node is not registered in this scope")
	ErrNodeRetirementChanged  = errors.New("node retirement plan or operation changed")
	ErrNodeRetirementBlocked  = errors.New("node retirement prerequisites are incomplete")
)

type NodeRetirementBlocker struct {
	Reason string
	Count  uint32
	IDs    []string
}

type NodeRetirementPreview struct {
	Scope      NodeRecoveryScope
	Blockers   []NodeRetirementBlocker
	PlanDigest string
}

type NodeRetirementRequest struct {
	Scope       NodeRecoveryScope
	PlanDigest  string
	OperationID string
}

func ValidNodeRetirementScope(scope NodeRecoveryScope) bool {
	return (InventoryObservationScope{NodeRecoveryScope: scope, IngressPointID: "retirement"}).Valid()
}

func (r NodeRetirementRequest) Valid() bool {
	return ValidNodeRetirementScope(r.Scope) && proofDigest(r.PlanDigest) && inventoryID(r.OperationID)
}

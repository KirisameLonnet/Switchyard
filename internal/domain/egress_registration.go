package domain

import (
	"errors"
	"slices"
	"strings"
)

var ErrEgressRegistrationOperation = errors.New("egress registration operation already has a different request")
var ErrEgressRegistrationArchived = errors.New("egress registration is archived")
var ErrEgressRegistrationPublished = errors.New("egress registration has a published target")
var ErrEgressRegistrationInUse = errors.New("a current policy or managed device uses the egress registration")

type EgressRegistrationReferences struct {
	Revision uint64
	Policies []EgressPolicyReference
	Devices  []EgressDeviceReference
}

func (r EgressRegistrationReferences) InUse() bool {
	return len(r.Policies) != 0 || len(r.Devices) != 0
}

type EgressPolicyReference struct {
	ResourceID        string
	Name              string
	DraftRevision     uint64
	PublishedRevision uint64
}

type EgressDeviceReference struct {
	Scope   NodeRecoveryScope
	Subject RoleBindingSubject
}

type CreateEgressRegistration struct {
	TenantID    string                   `json:"tenantId"`
	OperationID string                   `json:"operationId"`
	Name        string                   `json:"name"`
	Selection   InventoryEgressSelection `json:"selection"`
}

func (r CreateEgressRegistration) Valid() bool {
	return inventoryID(r.TenantID) && inventoryID(r.OperationID) && inventoryID(r.Name) && r.Selection.Valid() && r.Selection.Interface.Scope.TenantID == r.TenantID
}

func (r CreateEgressRegistration) RequestDigest(actor string) string {
	r.Selection.PathIDs = slices.Clone(r.Selection.PathIDs)
	slices.Sort(r.Selection.PathIDs)
	return policyPackageHash(struct {
		Type    string                   `json:"type"`
		Actor   string                   `json:"actor"`
		Request CreateEgressRegistration `json:"request"`
	}{"egress-registration.v1", actor, r})
}

func RegisteredEgressID(tenant, actor, operation string) string {
	return "registered-" + policyPackageHash([4]string{"egress-registration.v1", tenant, actor, operation})
}

func IsRegisteredEgressID(id string) bool {
	digest, ok := strings.CutPrefix(id, "registered-")
	return ok && inventoryDigest(digest)
}

func (r CreateEgressRegistration) ResourceID(actor string) string {
	return EgressTargetResourceID(r.TenantID, RegisteredEgressID(r.TenantID, actor, r.OperationID))
}

type UpdateEgressRegistration struct {
	TenantID         string
	ResourceID       string
	ExpectedRevision uint64
	Name             *string
	Selection        *InventoryEgressSelection
	Archive          bool
}

func (r UpdateEgressRegistration) Valid() bool {
	return inventoryID(r.TenantID) && IsEgressTargetResourceID(r.ResourceID) && r.ExpectedRevision != 0 &&
		(r.Name != nil || r.Selection != nil || r.Archive) && (!r.Archive || r.Name == nil && r.Selection == nil) &&
		(r.Name == nil || inventoryID(*r.Name)) && (r.Selection == nil || r.Selection.Valid() && r.Selection.Interface.Scope.TenantID == r.TenantID)
}

type EgressRegistration struct {
	TenantID   string                        `json:"tenantId"`
	ResourceID string                        `json:"resourceId"`
	EgressID   string                        `json:"egressId"`
	Name       string                        `json:"name"`
	Revision   uint64                        `json:"revision,string"`
	Archived   bool                          `json:"archived"`
	Evidence   InventoryEgressSelectionProof `json:"evidence"`
}

func (r EgressRegistration) Valid() bool {
	proof := r.Evidence
	if !inventoryID(r.TenantID) || !inventoryID(r.EgressID) || r.ResourceID != EgressTargetResourceID(r.TenantID, r.EgressID) ||
		!inventoryID(r.Name) || r.Revision == 0 || !proof.Selection.Valid() || proof.Selection.Interface.Scope.TenantID != r.TenantID ||
		(InventoryObservation{ObservedAt: proof.ObservedAt}).Time().IsZero() || !inventoryID(proof.NativeName) ||
		proof.NativeConfigurationID != "" && !inventoryID(proof.NativeConfigurationID) || len(proof.Paths) != len(proof.Selection.PathIDs) {
		return false
	}
	for i, path := range proof.Paths {
		if !path.Valid() || !slices.Contains(proof.Selection.PathIDs, path.ObservationID(proof.Selection.Interface)) || i > 0 && proof.Paths[i-1].Family >= path.Family {
			return false
		}
	}
	return true
}

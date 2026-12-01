package inventory

import (
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

func inventoryClient(row domain.InventoryClient) *v1.NativeInventoryClient {
	visibility := v1.InventoryVisibility_INVENTORY_VISIBILITY_UNKNOWN
	if row.Visibility == domain.SubjectIndividual {
		visibility = v1.InventoryVisibility_INVENTORY_VISIBILITY_INDIVIDUAL
	}
	if row.Visibility == domain.SubjectAggregate {
		visibility = v1.InventoryVisibility_INVENTORY_VISIBILITY_AGGREGATE
	}
	return &v1.NativeInventoryClient{CandidateId: row.CandidateID, InterfaceId: row.InterfaceID, Kind: row.Kind, LocalKey: row.LocalKey, NativeName: row.NativeName, Addresses: append([]string{}, row.Addresses...), Sources: append([]string{}, row.Sources...), Visibility: visibility, State: row.State, ManagementState: v1.ManagementState_MANAGEMENT_STATE_UNMANAGED}
}

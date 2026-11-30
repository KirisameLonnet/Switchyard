package inventory

import (
	"time"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

func projectInventoryIdentity(ref domain.InventoryInterfaceReference, observation domain.InventoryObservationView, confirmation *domain.InventoryInterfaceConfirmation, now time.Time) (*v1.InventoryInterfaceIdentityResolution, error) {
	view, err := domain.AssessInventoryInterfaceIdentity(ref, observation, confirmation, now)
	if err != nil {
		return nil, err
	}
	result := &v1.InventoryInterfaceIdentityResolution{}
	switch view.State {
	case domain.InventoryIdentityUnobserved:
		result.State = v1.InventoryIdentityState_INVENTORY_IDENTITY_STATE_UNOBSERVED
	case domain.InventoryIdentityMissing:
		result.State = v1.InventoryIdentityState_INVENTORY_IDENTITY_STATE_MISSING
	case domain.InventoryIdentityStale:
		result.State = v1.InventoryIdentityState_INVENTORY_IDENTITY_STATE_STALE
	case domain.InventoryIdentityUnconfirmed:
		result.State = v1.InventoryIdentityState_INVENTORY_IDENTITY_STATE_REQUIRES_CONFIRMATION
	case domain.InventoryIdentityConfirmed:
		result.State = v1.InventoryIdentityState_INVENTORY_IDENTITY_STATE_CONFIRMED
	default:
		return nil, domain.ErrInventoryConfirmation
	}
	if c := view.Confirmation; c != nil {
		result.Confirmation = projectInventoryConfirmation(*c)
	}
	return result, nil
}

func projectInventoryConfirmation(c domain.InventoryInterfaceConfirmation) *v1.InventoryInterfaceConfirmation {
	kind := v1.InventorySourceKind_INVENTORY_SOURCE_KIND_UNSPECIFIED
	switch c.Reference.Source.Kind {
	case domain.InventoryLinuxNetlink:
		kind = v1.InventorySourceKind_INVENTORY_SOURCE_KIND_LINUX_NETLINK
	case domain.InventoryOpenWrtNetifd:
		kind = v1.InventorySourceKind_INVENTORY_SOURCE_KIND_OPENWRT_NETIFD
	case domain.InventoryOPNsenseConfigd:
		kind = v1.InventorySourceKind_INVENTORY_SOURCE_KIND_OPNSENSE_CONFIGD
	}
	return &v1.InventoryInterfaceConfirmation{SchemaVersion: c.SchemaVersion, Revision: c.Revision, ActorId: c.ActorID, OperationId: c.OperationID, AuthorityId: c.AuthorityID, AuthorityEpoch: c.AuthorityEpoch, AuthorityGeneration: c.AuthorityGeneration,
		BootId: c.BootID, InterfaceId: c.Reference.InterfaceID, NativeConfigId: c.NativeConfigID, NativeVersion: c.NativeVersion, ObservationSha256: c.ObservationSHA256, ObservationSequence: c.ObservationSequence, SnapshotHash: c.SnapshotHash, ObservedAt: c.ObservedAt,
		TenantId: c.Reference.Scope.TenantID, NodeId: c.Reference.Scope.NodeID, NamespaceId: c.Reference.Scope.NamespaceID, IngressPointId: c.Reference.Scope.IngressPointID, SourceKind: kind, SourceKey: c.Reference.Source.NativeKey}
}

package domain

import (
	"math/bits"
	"net/netip"
)

// LinuxMeshRouteProtocol tags only resources in an explicitly owned mesh
// pool. The native executor still verifies namespace, journal and lease.
const LinuxMeshRouteProtocol uint8 = 243

// LinuxMeshPool is the node operator's one-time reservation of a table range,
// priority range and one exclusive mark field in a managed namespace.
type LinuxMeshPool struct {
	TableFirst    uint32 `json:"tableFirst"`
	PriorityFirst uint32 `json:"priorityFirst"`
	MarkMask      uint32 `json:"markMask"`
	Slots         uint32 `json:"slots"`
}

type LinuxMeshSlot struct {
	Table            uint32 `json:"table"`
	LookupPriority   uint32 `json:"lookupPriority"`
	TerminalPriority uint32 `json:"terminalPriority"`
	Mark             uint32 `json:"mark"`
	Mask             uint32 `json:"mask"`
}

// LinuxMeshUplink bounds allocation to a declared native uplink.
type LinuxMeshUplink struct {
	Interface       string              `json:"interface"`
	WireGuard       *LinuxWireGuardPath `json:"wireGuard,omitempty"`
	ConnectedPrefix netip.Prefix        `json:"connectedPrefix,omitzero"`
}

// InventoryLinuxMeshCapacity reports a locally reserved Linux mesh
// deployment. It grants no permission to modify the declared namespace.
type InventoryLinuxMeshCapacity struct {
	Pool       LinuxMeshPool     `json:"pool"`
	Uplinks    []LinuxMeshUplink `json:"uplinks"`
	NFTVersion string            `json:"nftVersion"`
	Prerouting LinuxRouteChain   `json:"prerouting"`
	Forwarding LinuxRouteChain   `json:"forwarding"`
}

func (c InventoryLinuxMeshCapacity) Valid() bool {
	if !c.Pool.Valid() || !inventoryID(c.NFTVersion) || len(c.Uplinks) == 0 || len(c.Uplinks) > 16 ||
		c.Prerouting.Table == c.Forwarding.Table && c.Prerouting.Chain == c.Forwarding.Chain {
		return false
	}
	for _, chain := range []LinuxRouteChain{c.Prerouting, c.Forwarding} {
		if !inventoryID(chain.Table) || !inventoryID(chain.Chain) || !inventoryID(chain.LeaseID) || !inventoryDigest(chain.BaseDigest) {
			return false
		}
	}
	for _, uplink := range c.Uplinks {
		if !inventoryID(uplink.Interface) {
			return false
		}
		if uplink.WireGuard != nil {
			if !uplink.WireGuard.Valid() || uplink.WireGuard.Local.Interface != uplink.Interface ||
				uplink.WireGuard.RouteProtocol != "static" || uplink.ConnectedPrefix.IsValid() {
				return false
			}
		} else if !uplink.ConnectedPrefix.IsValid() || uplink.ConnectedPrefix.Masked() != uplink.ConnectedPrefix || uplink.ConnectedPrefix.Addr().Is4In6() {
			return false
		}
	}
	return true
}

func (p LinuxMeshPool) Valid() bool {
	if p.Slots == 0 || p.Slots > MaxLinuxRoutedEgresses || p.TableFirst < 256 || p.TableFirst > 1<<31-p.Slots ||
		p.PriorityFirst == 0 || p.PriorityFirst > 32766-2*p.Slots || p.MarkMask == 0 {
		return false
	}
	field := p.MarkMask >> bits.TrailingZeros32(p.MarkMask)
	return field&(field+1) == 0 && field >= p.Slots
}

func (p LinuxMeshPool) Slot(index uint32) (LinuxMeshSlot, bool) {
	if !p.Valid() || index >= p.Slots {
		return LinuxMeshSlot{}, false
	}
	mark := (index + 1) << bits.TrailingZeros32(p.MarkMask)
	priority := p.PriorityFirst + 2*index
	return LinuxMeshSlot{Table: p.TableFirst + index, LookupPriority: priority, TerminalPriority: priority + 1,
		Mark: mark, Mask: p.MarkMask}, true
}

func (p LinuxMeshPool) Owns(slot LinuxMeshSlot) bool {
	if slot.Table < p.TableFirst {
		return false
	}
	expected, ok := p.Slot(slot.Table - p.TableFirst)
	return ok && expected == slot
}

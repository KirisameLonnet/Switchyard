package domain

import "math/bits"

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

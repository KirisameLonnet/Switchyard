package domain

import "net/netip"

// SelectorPosition is the zero-based index of a policy group's candidate
// egress inside one published version. Only positions the version approved are
// valid at the node; any other value must be rejected.
type SelectorPosition uint32

// ValidFor reports whether the position names a candidate of a group with n
// approved candidates.
func (p SelectorPosition) ValidFor(n int) bool {
	return n > 0 && uint64(p) < uint64(n)
}

// LinuxSelectorCandidate is one preinstalled egress a policy group may select.
// It carries everything the dataplane needs without a recompile: interface,
// next hop, dedicated mark and table.
type LinuxSelectorCandidate struct {
	Position  SelectorPosition    `json:"position"`
	EgressID  string              `json:"egressId"`
	LeaseID   string              `json:"leaseId"`
	Interface string              `json:"interface"`
	Gateway   netip.Addr          `json:"gateway,omitzero"`
	WireGuard *LinuxWireGuardPeer `json:"wireGuard,omitempty"`
	Mark      uint32              `json:"mark"`
	Mask      uint32              `json:"mask"`
	Table     uint32              `json:"table"`
}

// LinuxSelectorGroup is one policy group's local selector. Candidates keep the
// approved policy order, including candidates that are currently unavailable.
type LinuxSelectorGroup struct {
	ID         string                   `json:"id"`
	Family     PathAddressFamily        `json:"family"`
	Candidates []LinuxSelectorCandidate `json:"candidates"`
	Initial    SelectorPosition         `json:"initial"`
}

// CandidateOf returns the candidate at an approved position.
func (g LinuxSelectorGroup) CandidateOf(p SelectorPosition) (LinuxSelectorCandidate, bool) {
	if !p.ValidFor(len(g.Candidates)) || g.Candidates[p].Position != p {
		return LinuxSelectorCandidate{}, false
	}
	return g.Candidates[p], true
}

// LinuxSelectorMarks returns the union of candidate masks and marks.
func (g LinuxSelectorGroup) LinuxSelectorMarks() (mask, marks uint32) {
	for _, candidate := range g.Candidates {
		mask |= candidate.Mask
		marks |= candidate.Mark
	}
	return mask, marks
}

// Bits is the address width of the group's candidates.
func (g LinuxSelectorGroup) Bits() int {
	if g.Family == PathIPv6 {
		return 128
	}
	if g.Family == PathIPv4 {
		return 32
	}
	return 0
}

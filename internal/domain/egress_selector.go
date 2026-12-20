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
	Position    SelectorPosition    `json:"position"`
	EgressID    string              `json:"egressId"`
	LeaseID     string              `json:"leaseId"`
	Interface   string              `json:"interface"`
	DeviceRoute bool                `json:"deviceRoute,omitempty"`
	Gateway     netip.Addr          `json:"gateway,omitzero"`
	WireGuard   *LinuxWireGuardPeer `json:"wireGuard,omitempty"`
	Mark        uint32              `json:"mark"`
	Mask        uint32              `json:"mask"`
	Table       uint32              `json:"table"`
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

// LinuxLocalPolicyClass is one registered class of traffic the router itself
// originates. The node declares its own destinations, transport and optional
// socket owner; the compiler never derives a class from a hostname or a place.
type LinuxLocalPolicyClass struct {
	// ID names the class in audit and diagnostics only.
	ID string `json:"id"`
	// Family is the destination address width.
	Family PathAddressFamily `json:"family"`
	// Destinations are literal unicast prefixes or exact addresses.
	Destinations []netip.Prefix `json:"destinations"`
	// Protocols is the transport set; empty means every protocol.
	Protocols []uint8 `json:"protocols,omitempty"`
	// DestinationPorts bounds TCP/UDP destination ports; nil means any port.
	DestinationPorts []PortRange `json:"destinationPorts,omitempty"`
	// SocketOwnerUID restricts the class to one local socket owner.
	SocketOwnerUID *uint32 `json:"socketOwnerUid,omitempty"`
	// SourcePorts bounds the local TCP/UDP source port; it needs exactly one
	// of TCP or UDP in Protocols.
	SourcePorts []PortRange `json:"sourcePorts,omitempty"`
	// ExcludeDestinations are prefixes the class never matches. Unlike
	// Destinations they may be private, loopback or multicast.
	ExcludeDestinations []netip.Prefix `json:"excludeDestinations,omitempty"`
	// Egresses is the approved ordered candidate list. A single entry is a
	// fixed egress with no selector group.
	Egresses []string `json:"egresses"`
}

// LinuxLocalPolicy is the node's declared local-originated traffic policy. It
// reuses the same selector groups as forwarded traffic: candidates resolve to
// groups by their ordered egress tuple, so one switch moves both directions.
type LinuxLocalPolicy struct {
	// ProbeMark is the node's reserved probe mark. The renderer excludes it so
	// probe traffic is never classified by business policy.
	ProbeMark uint32 `json:"probeMark"`
	// UnderlayPrefixes are proxy-client server prefixes whose native static
	// routes must stay untouched. They are excluded by destination.
	UnderlayPrefixes []netip.Prefix          `json:"underlayPrefixes,omitempty"`
	Classes          []LinuxLocalPolicyClass `json:"classes"`
	// Routes and Selectors are the resolved output: one OUTPUT classification
	// per class and the selector groups its candidates reference.
	Routes    []LinuxLocalRoute    `json:"routes,omitempty"`
	Selectors []LinuxSelectorGroup `json:"selectors,omitempty"`
}

// LinuxLocalRoute is one rendered OUTPUT classification of a local class.
type LinuxLocalRoute struct {
	ClassID string            `json:"classId"`
	Family  PathAddressFamily `json:"family"`
	// An invalid Destination means the class has no destination list and is
	// selected by its source ports alone.
	Destination         netip.Addr            `json:"destination"`
	DestinationLast     netip.Addr            `json:"destinationLast,omitzero"`
	Protocols           []uint8               `json:"protocols,omitempty"`
	Transport           *LinuxRoutedTransport `json:"transport,omitempty"`
	SocketOwnerUID      *uint32               `json:"socketOwnerUid,omitempty"`
	SourcePorts         []PortRange           `json:"sourcePorts,omitempty"`
	ExcludeDestinations []netip.Prefix        `json:"excludeDestinations,omitempty"`
	EgressID            string                `json:"egressId"`
	EgressLeaseID       string                `json:"egressLeaseId"`
	Egress              string                `json:"egress"`
	Gateway             netip.Addr            `json:"gateway"`
	Mark                uint32                `json:"mark"`
	Mask                uint32                `json:"mask"`
	Table               uint32                `json:"table"`
	SelectorID          string                `json:"selectorId,omitempty"`
}

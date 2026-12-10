package domain

import "net/netip"

const MaxLinuxRoutedEgresses = 8

// LinuxRoutedTransport matches a known transport header and inclusive
// destination port range.
type LinuxRoutedTransport struct {
	Protocol uint8  `json:"protocol"`
	First    uint16 `json:"first"`
	Last     uint16 `json:"last"`
}

// LinuxRouteChain binds an existing chain owned by the tenant.
type LinuxRouteChain struct {
	Table      string `json:"table"`
	Chain      string `json:"chain"`
	LeaseID    string `json:"leaseId"`
	BaseDigest string `json:"baseDigest"`
}

// LinuxRouteSelection describes one proven source and destination interval
// using an existing Linux next hop and dedicated RPDB table.
type LinuxRouteSelection struct {
	// AddressIntervals permits a wholly proven unicast interval independent
	// of TCP/UDP ports. IPProtocol nil means all protocols in that class.
	AddressIntervals bool                  `json:"addressIntervals,omitempty"`
	IPProtocol       *uint8                `json:"ipProtocol,omitempty"`
	SubjectID        string                `json:"subjectId"`
	RuleID           string                `json:"ruleId"`
	EgressID         string                `json:"egressId"`
	EgressLeaseID    string                `json:"egressLeaseId"`
	Source           netip.Addr            `json:"source"`
	SourceLast       netip.Addr            `json:"sourceLast,omitzero"`
	Destination      netip.Addr            `json:"destination"`
	DestinationLast  netip.Addr            `json:"destinationLast,omitzero"`
	Ingress          string                `json:"ingress"`
	Egress           string                `json:"egress"`
	DeviceRoute      bool                  `json:"deviceRoute,omitempty"`
	Gateway          netip.Addr            `json:"gateway"`
	WireGuard        *LinuxWireGuardPath   `json:"wireGuard,omitempty"`
	WireGuardPrefix  netip.Prefix          `json:"wireGuardPrefix,omitzero"`
	Mark             uint32                `json:"mark"`
	Mask             uint32                `json:"mask"`
	Table            uint32                `json:"table"`
	LookupPriority   uint32                `json:"lookupPriority"`
	TerminalPriority uint32                `json:"terminalPriority"`
	MaxPacketBytes   uint32                `json:"maxPacketBytes"`
	Transport        *LinuxRoutedTransport `json:"transport,omitempty"`
	MeshOwned        bool                  `json:"meshOwned,omitempty"`
	// DNSSet is populated from the verified staged-only DNS attachment.
	DNSSet string `json:"dnsSet,omitempty"`
	// SelectorID names the policy group whose local selector picks this route's
	// egress. Empty means the route is fixed by the published version.
	SelectorID string `json:"selectorId,omitempty"`
}

func (route LinuxRouteSelection) NativeNextHop() netip.Addr {
	if route.WireGuard != nil {
		// Linux reports the packet's destination for the nftables next-hop
		// expression when the selected host route is directly attached.
		return route.Destination
	}
	return route.Gateway
}

func (route LinuxRouteSelection) UsesDynamicNextHop() bool {
	return route.WireGuard != nil && route.DestinationLast.IsValid()
}

func (route LinuxRouteSelection) LastSource() netip.Addr {
	if route.SourceLast.IsValid() {
		return route.SourceLast
	}
	return route.Source
}

func (route LinuxRouteSelection) LastDestination() netip.Addr {
	if route.DestinationLast.IsValid() {
		return route.DestinationLast
	}
	return route.Destination
}

// LinuxUnavailableEgress identifies an earlier leased policy choice whose
// dedicated routing table must be empty when the plan is installed.
type LinuxUnavailableEgress struct {
	EgressID         string              `json:"egressId"`
	LeaseID          string              `json:"leaseId"`
	Interface        string              `json:"interface"`
	DeviceRoute      bool                `json:"deviceRoute,omitempty"`
	Gateway          netip.Addr          `json:"gateway"`
	Mark             uint32              `json:"mark"`
	Mask             uint32              `json:"mask"`
	Table            uint32              `json:"table"`
	LookupPriority   uint32              `json:"lookupPriority"`
	TerminalPriority uint32              `json:"terminalPriority"`
	Family           PathAddressFamily   `json:"family,omitempty"`
	WireGuard        *LinuxWireGuardPeer `json:"wireGuard,omitempty"`
}

func (egress LinuxUnavailableEgress) FamilyBits() int {
	if egress.WireGuard == nil {
		return egress.Gateway.BitLen()
	}
	switch egress.Family {
	case PathIPv4:
		return 32
	case PathIPv6:
		return 128
	}
	return 0
}

// LinuxRoutedProgram marks the covered packet pairs in the leased prerouting
// chain. Its forwarding chain protects the covered egress and blocks other
// forwarded traffic from the managed role addresses.
type LinuxRoutedProgram struct {
	NodeID              string                   `json:"nodeId"`
	NamespaceID         string                   `json:"namespaceId"`
	NFTVersion          string                   `json:"nftVersion"`
	GuardNextHop        bool                     `json:"guardNextHop,omitempty"`
	Prerouting          LinuxRouteChain          `json:"prerouting"`
	Forwarding          LinuxRouteChain          `json:"forwarding"`
	ManagedSources      []LinuxForwardBlock      `json:"managedSources"`
	Routes              []LinuxRouteSelection    `json:"routes"`
	UnavailableEgresses []LinuxUnavailableEgress `json:"unavailableEgresses,omitempty"`
	DevicePolicy        *LinuxRoutedDevicePolicy `json:"devicePolicy,omitempty"`
	Selectors           []LinuxSelectorGroup     `json:"selectors,omitempty"`
	MeshRetirementOf    string                   `json:"meshRetirementOf,omitempty"`
}

// LinuxRoutedDevicePolicy restricts forwarding ownership to the same
// destination scope the operator reviewed in the device workspace. A final
// withdrawal names the exact preceding program and leaves the leases empty.
type LinuxRoutedDevicePolicy struct {
	Scope        LinuxBlockScope `json:"scope"`
	WithdrawalOf string          `json:"withdrawalOf,omitempty"`
}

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
	// Ordered marks a selection from a policy lowered with first-match
	// semantics, so it may overlap another ordered rule from the same source.
	// A selection without it keeps the disjoint-progress check even when the
	// program also holds ordered rules from another source.
	Ordered bool `json:"ordered,omitempty"`
	// DestinationSet names one interval set of the containing program. When
	// set, the rule matches the destination address against that set and
	// Destination/DestinationLast stay empty. Membership of every member is
	// proven by the installed set content, not by one rule per prefix.
	DestinationSet string `json:"destinationSet,omitempty"`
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

// LinuxRoutedAddressSet is one named nft interval set owned by a routed
// program. Prefixes are canonical: masked, ascending, disjoint and never
// adjacent. The name is derived from the canonical content, so installing a
// program never rewrites a set that another installed program still
// references.
type LinuxRoutedAddressSet struct {
	Name     string         `json:"name"`
	Prefixes []netip.Prefix `json:"prefixes"`
}

// Family reports the single address family of the set. An empty set has none.
func (set LinuxRoutedAddressSet) Family() PathAddressFamily {
	if len(set.Prefixes) == 0 {
		return ""
	}
	if set.Prefixes[0].Addr().Is6() {
		return PathIPv6
	}
	return PathIPv4
}

// Contains reports whether the canonical member list covers address.
func (set LinuxRoutedAddressSet) Contains(address netip.Addr) bool {
	for _, prefix := range set.Prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

// LinuxRoutedProgram marks the covered packet pairs in the leased prerouting
// chain. Its forwarding chain protects the covered egress and blocks other
// forwarded traffic from the managed role addresses.
type LinuxRoutedProgram struct {
	NodeID         string                `json:"nodeId"`
	NamespaceID    string                `json:"namespaceId"`
	NFTVersion     string                `json:"nftVersion"`
	GuardNextHop   bool                  `json:"guardNextHop,omitempty"`
	Prerouting     LinuxRouteChain       `json:"prerouting"`
	Forwarding     LinuxRouteChain       `json:"forwarding"`
	ManagedSources []LinuxForwardBlock   `json:"managedSources"`
	Routes         []LinuxRouteSelection `json:"routes"`
	// Ordered marks a program that contains at least one policy lowered with
	// first-match semantics. Such rules may overlap; each rule keeps its own
	// source, protocol and port predicates and only a large destination
	// becomes an interval set.
	Ordered     bool                    `json:"ordered,omitempty"`
	AddressSets []LinuxRoutedAddressSet `json:"addressSets,omitempty"`
	// StaleAddressSets names every owned set the previous program installed
	// and this one no longer references. The forwarding batch removes them
	// after the chain flush, so a member change never leaks the old set.
	StaleAddressSets    []string                 `json:"staleAddressSets,omitempty"`
	UnavailableEgresses []LinuxUnavailableEgress `json:"unavailableEgresses,omitempty"`
	DevicePolicy        *LinuxRoutedDevicePolicy `json:"devicePolicy,omitempty"`
	Selectors           []LinuxSelectorGroup     `json:"selectors,omitempty"`
	MeshRetirementOf    string                   `json:"meshRetirementOf,omitempty"`
}

// AddressSet returns the set a route destination references, if any.
func (program LinuxRoutedProgram) AddressSet(name string) (LinuxRoutedAddressSet, bool) {
	for _, set := range program.AddressSets {
		if set.Name == name {
			return set, true
		}
	}
	return LinuxRoutedAddressSet{}, false
}

// RouteDestinationSample returns one destination a native proof may observe
// for this selection. A set selection reports its first member; membership of
// the remaining members is proven by the installed set content.
func (program LinuxRoutedProgram) RouteDestinationSample(route LinuxRouteSelection) (netip.Addr, bool) {
	if route.DestinationSet == "" {
		return route.Destination, route.Destination.IsValid()
	}
	set, ok := program.AddressSet(route.DestinationSet)
	if !ok || len(set.Prefixes) == 0 {
		return netip.Addr{}, false
	}
	return set.Prefixes[0].Addr(), true
}

// LinuxRoutedDevicePolicy restricts forwarding ownership to the same
// destination scope the operator reviewed in the device workspace. A final
// withdrawal names the exact preceding program and leaves the leases empty.
type LinuxRoutedDevicePolicy struct {
	Scope        LinuxBlockScope `json:"scope"`
	WithdrawalOf string          `json:"withdrawalOf,omitempty"`
}

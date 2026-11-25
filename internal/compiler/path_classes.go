package compiler

import (
	"net/netip"
	"slices"

	"switchyard/internal/domain"
)

const maxPathClassRegions = 4096

// PathSelectionRegion describes selected forwarding over a region of a frozen
// directional observation. State and selection IDs use that observation's
// namespace. Capturing complete selection regions belongs to inventory.
type PathSelectionRegion struct {
	Packets     PacketClass                `json:"packets"`
	Selection   domain.ForwardingSelection `json:"selection"`
	Translation AddressTranslation         `json:"translation,omitzero"`
}

// AddressTranslation describes observed address-only NAT. An invalid address
// preserves that field. Observed port translation needs a separate proof.
type AddressTranslation struct {
	LeaseID     string     `json:"leaseId,omitempty"`
	Source      netip.Addr `json:"source,omitzero"`
	Destination netip.Addr `json:"destination,omitzero"`
}

// PathClassObservations binds regional selections to the same fixed snapshots
// as the single-packet path. Every visited state needs a covering region; a
// missing selection or overlapping different selection blocks the class.
type PathClassObservations struct {
	Forward []PathSelectionRegion `json:"forward"`
	Return  []PathSelectionRegion `json:"return"`
}

// ValidateClassPathWitness verifies the entire supplied packet class against
// independently collected selection regions in both directions. Routing
// selection on the return path must cover every possible destination port
// because the policy does not constrain the forward source port.
func ValidateClassPathWitness(class PacketClass, input domain.PathWitnessInput, observed PathClassObservations) (domain.PathTraceResult, error) {
	var empty domain.PathTraceResult
	if !validPacketClass(class, input.Trace.Family) || !input.Trace.Forward.Complete || !input.Trace.Return.Complete ||
		!prefixCovers(input.IngressSourceRange, class.Source) ||
		exceedsTraceLimit(len(observed.Forward), len(observed.Return), maxPathClassRegions) {
		return empty, ErrUnverifiedPath
	}
	trace, err := ValidatePathWitness(input)
	if err != nil {
		return empty, err
	}
	if len(trace.Forward.Selections) == 0 || len(trace.Return.Selections) == 0 {
		return empty, ErrUnverifiedPath
	}
	packets := make(map[string]domain.PathPacketContext, len(input.PacketContexts))
	for _, packet := range input.PacketContexts {
		packets[packet.ID] = packet
	}
	forward, err := verifyClassDirection("forward", input.Trace.Family, class, packets,
		input.Trace.Forward, trace.Forward, input.ForwardHops, observed.Forward)
	if err != nil {
		return empty, err
	}
	reply := reverseClass(forward)
	returned, err := verifyClassDirection("return", input.Trace.Family, reply, packets,
		input.Trace.Return, trace.Return, input.ReturnHops, observed.Return)
	if err != nil {
		return empty, err
	}
	if returned.Source != class.Destination || returned.Destination != class.Source {
		return empty, &PathValidationError{"return", trace.Return.AtStateID, "return does not restore the ingress address class"}
	}
	return trace, nil
}

func reverseClass(class PacketClass) PacketClass {
	class.Source, class.Destination = class.Destination, class.Source
	if class.Ports != nil {
		class.Ports = &domain.PortRange{First: 0, Last: 65535}
	}
	return class
}

func verifyClassDirection(direction string, family domain.PathAddressFamily, class PacketClass, packets map[string]domain.PathPacketContext,
	input domain.DirectionalPathInput, trace domain.DirectionalPathTrace, observed []domain.PathHopObservation, regions []PathSelectionRegion,
) (PacketClass, error) {
	var empty PacketClass
	states := make(map[string]domain.ForwardingState, len(input.States))
	for _, state := range input.States {
		states[state.ID] = state
	}
	hops := make(map[string]domain.PathHopObservation, len(observed))
	for _, hop := range observed {
		hops[hop.Selection.StateID] = hop
	}
	regionsByState := make(map[string][]PathSelectionRegion, len(input.States))
	for _, region := range regions {
		if _, known := states[region.Selection.StateID]; !known || !validPacketClass(region.Packets, family) ||
			!validRegionTranslation(region, family) {
			return empty, &PathValidationError{direction, region.Selection.StateID, "invalid regional selection observation"}
		}
		regionsByState[region.Selection.StateID] = append(regionsByState[region.Selection.StateID], region)
	}
	for _, edge := range trace.Selections {
		before := packets[states[edge.StateID].PacketContextID]
		after := packets[states[edge.NextStateID].PacketContextID]
		hop := hops[edge.StateID]
		translation := observedTranslation(hop.NATLeaseID, before, after)
		if !withinClass(class.Source, before.Source) || !withinClass(class.Destination, before.Destination) ||
			!regionsSelectClass(regionsByState[edge.StateID], class, edge, translation) {
			return empty, &PathValidationError{direction, edge.StateID, "regional observations do not unambiguously select the whole packet class"}
		}
		source, sourceOK := translateClassRange(class.Source, before.Source, after.Source)
		destination, destinationOK := translateClassRange(class.Destination, before.Destination, after.Destination)
		if !sourceOK || !destinationOK {
			return empty, &PathValidationError{direction, edge.StateID, "address translation is unproven for the full class"}
		}
		class.Source, class.Destination = source, destination
		if !hopCoversClass(hop, family, class) {
			return empty, &PathValidationError{direction, edge.StateID, "route prefix, adjacency or AllowedIPs do not cover the full class"}
		}
	}
	return class, nil
}

func translateClassRange(bounds AddressClass, before, after netip.Addr) (AddressClass, bool) {
	if before == after {
		return bounds, true
	}
	if bounds.First != bounds.Last {
		return AddressClass{}, false
	}
	return AddressClass{First: after, Last: after}, true
}

func observedTranslation(lease string, before, after domain.PathPacketContext) AddressTranslation {
	translation := AddressTranslation{LeaseID: lease}
	if before.Source != after.Source {
		translation.Source = after.Source
	}
	if before.Destination != after.Destination {
		translation.Destination = after.Destination
	}
	return translation
}

func validRegionTranslation(region PathSelectionRegion, family domain.PathAddressFamily) bool {
	translation := region.Translation
	if translation == (AddressTranslation{}) {
		return true
	}
	if !validPlanID(translation.LeaseID) || !translation.Source.IsValid() && !translation.Destination.IsValid() {
		return false
	}
	return validRegionAddressTranslation(translation.Source, region.Packets.Source, family) &&
		validRegionAddressTranslation(translation.Destination, region.Packets.Destination, family)
}

func validRegionAddressTranslation(after netip.Addr, before AddressClass, family domain.PathAddressFamily) bool {
	return !after.IsValid() || pathFamilyAddress(after, family) && before.First == before.Last && before.First != after
}

func regionsSelectClass(regions []PathSelectionRegion, class PacketClass, selection domain.ForwardingSelection, translation AddressTranslation) bool {
	var covering []PacketClass
	for _, region := range regions {
		if !classOverlaps(region.Packets, class) {
			continue
		}
		if region.Selection != selection || region.Translation != translation {
			return false
		}
		covering = append(covering, region.Packets)
	}
	return coveredByRegions(class, covering)
}

func hopCoversClass(hop domain.PathHopObservation, family domain.PathAddressFamily, class PacketClass) bool {
	if !prefixCovers(hop.SelectedPrefix, class.Destination) {
		return false
	}
	if hop.Link == domain.PathLinkWireGuard {
		return allowedPrefixesCover(hop.PeerOutboundAllowed, family, class.Destination) &&
			allowedPrefixesCover(hop.PeerInboundAllowed, family, class.Source)
	}
	return hop.Gateway.IsValid() || prefixCovers(hop.ConnectedPrefix, class.Destination)
}

func allowedPrefixesCover(prefixes []netip.Prefix, family domain.PathAddressFamily, bounds AddressClass) bool {
	var ranges []AddressClass
	for _, prefix := range prefixes {
		if pathFamilyPrefix(prefix, family) {
			ranges = append(ranges, AddressClass{First: prefix.Addr(), Last: finalPrefixAddress(prefix)})
		}
	}
	slices.SortFunc(ranges, func(a, b AddressClass) int { return a.First.Compare(b.First) })
	cursor := bounds.First
	for _, interval := range ranges {
		if interval.First.Compare(cursor) > 0 {
			break
		}
		if interval.Last.Compare(bounds.Last) >= 0 {
			return true
		}
		if interval.Last.Compare(cursor) >= 0 {
			cursor = interval.Last.Next()
		}
	}
	return false
}

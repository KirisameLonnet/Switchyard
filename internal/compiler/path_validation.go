package compiler

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"switchyard/internal/domain"
)

var ErrUnverifiedPath = errors.New("unverified layer-3 path")

type PathValidationError struct {
	Direction string
	StateID   string
	Reason    string
}

func (e *PathValidationError) Error() string {
	return fmt.Sprintf("%s: %s state %q: %s", ErrUnverifiedPath, e.Direction, e.StateID, e.Reason)
}

func (*PathValidationError) Unwrap() error { return ErrUnverifiedPath }

type pathAddressPair struct{ source, destination netip.Addr }

type pathNATChange struct {
	lease         string
	before, after pathAddressPair
}

func (p pathAddressPair) reversed() pathAddressPair {
	return pathAddressPair{source: p.destination, destination: p.source}
}

func packetAddresses(p domain.PathPacketContext) pathAddressPair {
	return pathAddressPair{source: p.Source, destination: p.Destination}
}

// ValidatePathWitness checks the explicit layer-3 observations for one
// selected packet path and its reciprocal return. Compiler callers
// must still prove coverage across every affected traffic class and validate
// role classification, terminal delivery and platform capabilities.
func ValidatePathWitness(input domain.PathWitnessInput) (domain.PathTraceResult, error) {
	trace, err := TraceForwardingStates(input.Trace)
	if err != nil {
		return domain.PathTraceResult{}, fmt.Errorf("%w: %v", ErrUnverifiedPath, err)
	}
	if trace.Forward.Status != domain.PathTraceArrived {
		return domain.PathTraceResult{}, &PathValidationError{"forward", trace.Forward.AtStateID, string(trace.Forward.Status)}
	}
	if trace.Return.Status != domain.PathTraceArrived {
		return domain.PathTraceResult{}, &PathValidationError{"return", trace.Return.AtStateID, string(trace.Return.Status)}
	}
	if len(input.PacketContexts) > MaxPathTraceStates || len(input.NATLeases) > MaxPathTraceStates {
		return domain.PathTraceResult{}, ErrUnverifiedPath
	}
	packets := make(map[string]domain.PathPacketContext, len(input.PacketContexts))
	for _, packet := range input.PacketContexts {
		if !validPlanID(packet.ID) || !pathFamilyAddress(packet.Source, input.Trace.Family) ||
			!pathFamilyAddress(packet.Destination, input.Trace.Family) || packet.Length < minimumPacketLength(input.Trace.Family) || packet.Length > 65535 {
			return domain.PathTraceResult{}, ErrUnverifiedPath
		}
		if _, exists := packets[packet.ID]; exists {
			return domain.PathTraceResult{}, ErrUnverifiedPath
		}
		packets[packet.ID] = packet
	}
	leases := make(map[string]domain.PathNATLease, len(input.NATLeases))
	for _, lease := range input.NATLeases {
		if !validPlanID(lease.ID) || !validPlanID(lease.NodeID) || lease.TenantID != input.Trace.TenantID {
			return domain.PathTraceResult{}, ErrUnverifiedPath
		}
		if _, exists := leases[lease.ID]; exists {
			return domain.PathTraceResult{}, ErrUnverifiedPath
		}
		leases[lease.ID] = lease
	}
	forward, err := validateDirectionWitness("forward", input.Trace.Family, input.Trace.Forward, trace.Forward, input.ForwardHops, packets, leases)
	if err != nil {
		return domain.PathTraceResult{}, err
	}
	reverse, err := validateDirectionWitness("return", input.Trace.Family, input.Trace.Return, trace.Return, input.ReturnHops, packets, leases)
	if err != nil {
		return domain.PathTraceResult{}, err
	}
	start := pathBoundaryPacket(input.Trace.Forward, input.Trace.Forward.StartStateID, packets)
	end := pathBoundaryPacket(input.Trace.Forward, input.Trace.Forward.GoalStateID, packets)
	replyStart := pathBoundaryPacket(input.Trace.Return, input.Trace.Return.StartStateID, packets)
	replyEnd := pathBoundaryPacket(input.Trace.Return, input.Trace.Return.GoalStateID, packets)
	if !pathFamilyPrefix(input.IngressSourceRange, input.Trace.Family) || !input.IngressSourceRange.Contains(start.source) {
		return domain.PathTraceResult{}, &PathValidationError{"forward", input.Trace.Forward.StartStateID, "packet is outside the ingress source range"}
	}
	if end.reversed() != replyStart || start.reversed() != replyEnd || !inverseNAT(forward, reverse) {
		return domain.PathTraceResult{}, &PathValidationError{"return", input.Trace.Return.GoalStateID, "return packet or NAT ownership does not invert the forward path"}
	}
	return trace, nil
}

func validateDirectionWitness(direction string, family domain.PathAddressFamily, input domain.DirectionalPathInput, trace domain.DirectionalPathTrace,
	observations []domain.PathHopObservation, packets map[string]domain.PathPacketContext, leases map[string]domain.PathNATLease) ([]pathNATChange, error) {
	if len(observations) != len(trace.Selections) {
		return nil, &PathValidationError{direction, trace.AtStateID, "missing or surplus selected-hop observations"}
	}
	byState := make(map[string]domain.PathHopObservation, len(observations))
	for _, hop := range observations {
		if _, exists := byState[hop.Selection.StateID]; exists {
			return nil, &PathValidationError{direction, hop.Selection.StateID, "duplicate hop observation"}
		}
		byState[hop.Selection.StateID] = hop
	}
	states := make(map[string]domain.ForwardingState, len(input.States))
	for _, state := range input.States {
		states[state.ID] = state
	}
	for _, id := range trace.StateIDs {
		if _, exists := packets[states[id].PacketContextID]; !exists {
			return nil, &PathValidationError{direction, id, "missing packet context"}
		}
	}
	var translations []pathNATChange
	for _, selection := range trace.Selections {
		from, to := states[selection.StateID], states[selection.NextStateID]
		hop, found := byState[from.ID]
		if !found || hop.Selection != selection || hop.ReceivingInterfaceID != to.IngressInterfaceID {
			return nil, &PathValidationError{direction, from.ID, "hop observation disagrees with the selected route, link or receiving interface"}
		}
		before, after := packets[from.PacketContextID], packets[to.PacketContextID]
		if problem := validateHopObservation(family, hop, before, after); problem != "" {
			return nil, &PathValidationError{direction, from.ID, problem}
		}
		beforeAddresses, afterAddresses := packetAddresses(before), packetAddresses(after)
		if beforeAddresses != afterAddresses {
			lease, found := leases[hop.NATLeaseID]
			if !found || lease.NodeID != from.NodeID {
				return nil, &PathValidationError{direction, from.ID, "address translation has no matching NAT lease on this node"}
			}
			translations = append(translations, pathNATChange{lease.ID, beforeAddresses, afterAddresses})
		} else if hop.NATLeaseID != "" {
			return nil, &PathValidationError{direction, from.ID, "unexplained NAT lease"}
		}
	}
	return translations, nil
}

func validateHopObservation(family domain.PathAddressFamily, hop domain.PathHopObservation, before, after domain.PathPacketContext) string {
	if !pathFamilyPrefix(hop.SelectedPrefix, family) || !hop.SelectedPrefix.Contains(after.Destination) ||
		!validObservedNextHop(family, hop, after.Destination) {
		return "selected route or on-link next hop does not cover the packet"
	}
	if before.Length != after.Length {
		return "packet length changed without a supported fragmentation model"
	}
	required := after.Length
	if family == domain.PathIPv6 {
		required = max(required, 1280)
	}
	if hop.OutgoingMTU < required || hop.IncomingMTU < required {
		return "observed MTU is insufficient for the packet"
	}
	switch hop.Link {
	case domain.PathLinkIP:
		if len(hop.PeerOutboundAllowed) != 0 || len(hop.PeerInboundAllowed) != 0 {
			return "IP link has inconsistent tunnel constraints"
		}
	case domain.PathLinkWireGuard:
		if !peerAllows(family, hop.PeerOutboundAllowed, after.Destination) || !peerAllows(family, hop.PeerInboundAllowed, after.Source) {
			return "WireGuard AllowedIPs reject the packet source or destination"
		}
	default:
		return "unknown link type"
	}
	return ""
}

func validObservedNextHop(family domain.PathAddressFamily, hop domain.PathHopObservation, destination netip.Addr) bool {
	if hop.Gateway.IsValid() {
		return pathFamilyAddress(hop.Gateway, family) && !hop.Gateway.IsUnspecified() && !hop.Gateway.IsMulticast() &&
			pathFamilyPrefix(hop.ConnectedPrefix, family) && hop.ConnectedPrefix.Contains(hop.Gateway)
	}
	if hop.Link == domain.PathLinkWireGuard {
		// Direct tunnel routes resolve the peer using its destination AllowedIPs.
		return !hop.ConnectedPrefix.IsValid()
	}
	return pathFamilyPrefix(hop.ConnectedPrefix, family) && hop.ConnectedPrefix.Contains(destination)
}

func peerAllows(family domain.PathAddressFamily, prefixes []netip.Prefix, address netip.Addr) bool {
	if len(prefixes) > 4096 {
		return false
	}
	for _, prefix := range prefixes {
		if !prefix.IsValid() || prefix != prefix.Masked() || prefix.Addr().Is4In6() || prefix.Addr().Zone() != "" {
			return false
		}
	}
	return slices.ContainsFunc(prefixes, func(prefix netip.Prefix) bool {
		return pathFamilyPrefix(prefix, family) && prefix.Contains(address)
	})
}

func inverseNAT(forward, reverse []pathNATChange) bool {
	if len(forward) != len(reverse) {
		return false
	}
	for i, rule := range forward {
		reply := reverse[len(reverse)-1-i]
		if reply.lease != rule.lease || reply.before != rule.after.reversed() || reply.after != rule.before.reversed() {
			return false
		}
	}
	return true
}

func pathBoundaryPacket(direction domain.DirectionalPathInput, stateID string, packets map[string]domain.PathPacketContext) pathAddressPair {
	for _, state := range direction.States {
		if state.ID == stateID {
			return packetAddresses(packets[state.PacketContextID])
		}
	}
	return pathAddressPair{}
}

func pathFamilyAddress(address netip.Addr, family domain.PathAddressFamily) bool {
	return validAddress(address) && (address.Is4() == (family == domain.PathIPv4))
}

func pathFamilyPrefix(prefix netip.Prefix, family domain.PathAddressFamily) bool {
	return prefix.IsValid() && prefix == prefix.Masked() && pathFamilyAddress(prefix.Addr(), family)
}

func minimumPacketLength(family domain.PathAddressFamily) uint32 {
	if family == domain.PathIPv6 {
		return 40
	}
	return 20
}

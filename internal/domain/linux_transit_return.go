package domain

import (
	"net/netip"
	"strings"
)

// LinuxTransitReturnPath is one selected IP reply hop for a remote policy
// scope. The consumer and rule identify the flow that requires this proof.
type LinuxTransitReturnPath struct {
	Consumer        NodeRecoveryScope   `json:"consumer"`
	RuleUUID        string              `json:"ruleUuid"`
	Snapshot        PathSnapshotRef     `json:"snapshot"`
	State           ForwardingState     `json:"state"`
	Selection       ForwardingSelection `json:"selection"`
	Peer            ForwardingState     `json:"peer"`
	Packet          PathPacketContext   `json:"packet"`
	Prefix          netip.Prefix        `json:"prefix"`
	Gateway         netip.Addr          `json:"gateway,omitzero"`
	ConnectedPrefix netip.Prefix        `json:"connectedPrefix"`
}

func (p LinuxTransitReturnPath) Valid(node, routingContext string) bool {
	state, peer, edge, packet := p.State, p.Peer, p.Selection, p.Packet
	if !validRouteStageScope(p.Consumer, "opnsense") || p.Consumer.NodeID == node ||
		!validRouteStageText(p.RuleUUID) || !validRouteStageText(p.Snapshot.SourceID) ||
		!validRouteStageText(p.Snapshot.Version) || !proofDigest(p.Snapshot.Digest) ||
		state.NodeID != node || state.RoutingContextID != routingContext || state.TenantID != p.Consumer.TenantID ||
		peer.TenantID != state.TenantID || peer.NodeID == node || peer.Family != state.Family ||
		!validRouteStageText(peer.NodeID) || !validRouteStageText(peer.IngressInterfaceID) || !validRouteStageText(peer.PacketContextID) ||
		!validRouteStageText(peer.RoutingContextID) ||
		edge.Kind != ForwardSelected || state.ID == peer.ID || edge.StateID != state.ID || edge.NextStateID != peer.ID ||
		!validRouteStageText(state.ID) || !validRouteStageText(peer.ID) || !validRouteStageText(edge.RouteID) ||
		!validRouteStageText(edge.NextHopID) || !validRouteStageText(edge.LinkID) ||
		!validLinuxTransitInterface(state.IngressInterfaceID) || !validLinuxTransitInterface(edge.OutgoingInterfaceID) ||
		state.IngressInterfaceID == edge.OutgoingInterfaceID || packet.ID != state.PacketContextID || !validRouteStageText(packet.ID) ||
		!ValidLinuxUnicastRange(packet.Source, packet.Source) || !ValidLinuxUnicastRange(packet.Destination, packet.Destination) ||
		packet.Source.BitLen() != packet.Destination.BitLen() ||
		!p.Prefix.IsValid() || p.Prefix != p.Prefix.Masked() || !p.Prefix.Contains(packet.Destination) {
		return false
	}
	if state.Family != PathIPv4 && state.Family != PathIPv6 || packet.Source.Is4() != (state.Family == PathIPv4) ||
		packet.Length == 0 || packet.Length > 65535 {
		return false
	}
	if !p.Gateway.IsValid() {
		return p.Prefix.Bits() > 0 && p.ConnectedPrefix == p.Prefix
	}
	return p.Gateway.BitLen() == packet.Source.BitLen() && p.Gateway.Zone() == "" && !p.Gateway.Is4In6() &&
		(p.Gateway.IsGlobalUnicast() || p.Gateway.IsLinkLocalUnicast()) &&
		p.ConnectedPrefix.IsValid() && p.ConnectedPrefix == p.ConnectedPrefix.Masked() &&
		p.ConnectedPrefix.Bits() > 0 && p.ConnectedPrefix.Contains(p.Gateway)
}

func validLinuxTransitInterface(name string) bool {
	return validRouteStageText(name) && len(name) < 16 && name != "." && name != ".." && !strings.ContainsAny(name, " /:*")
}

// OrderKey indexes one witnessed PF reply for a projected Linux scope.
// Different gateway witnesses for the same native packet must agree.
func (p LinuxTransitReturnPath) OrderKey() string {
	return strings.Join([]string{p.Consumer.TenantID, p.Consumer.NodeID, p.Consumer.NamespaceID, p.RuleUUID, p.Snapshot.SourceID,
		p.Snapshot.Version, p.Snapshot.Digest, p.State.ID, p.Selection.NextStateID}, "\x00")
}

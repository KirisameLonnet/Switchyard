package domain

import "net/netip"

// PathPacketContext supplies the layer-3 fields for one frozen forwarding
// state. Length is the packet's size at the IP layer.
type PathPacketContext struct {
	ID                  string
	Source, Destination netip.Addr
	Length              uint32
}

type PathLinkKind string

const (
	PathLinkIP        PathLinkKind = "ip"
	PathLinkWireGuard PathLinkKind = "wireguard"
)

// PathHopObservation supplies the concrete next-hop, packet and link
// constraints for one selection in the inventory snapshot.
type PathHopObservation struct {
	Selection            ForwardingSelection
	ReceivingInterfaceID string
	Link                 PathLinkKind
	SelectedPrefix       netip.Prefix
	Gateway              netip.Addr
	ConnectedPrefix      netip.Prefix
	OutgoingMTU          uint32
	IncomingMTU          uint32
	PeerOutboundAllowed  []netip.Prefix
	PeerInboundAllowed   []netip.Prefix
	NATLeaseID           string
}

// PathNATLease identifies the observed owner of a layer-3 translation.
type PathNATLease struct {
	ID, TenantID, NodeID string
}

// PathWitnessInput binds one selected forward and return path to layer-3
// observations. Inputs must come from consistent, verified inventory and
// ownership snapshots.
type PathWitnessInput struct {
	Trace              PathTraceInput
	PacketContexts     []PathPacketContext
	ForwardHops        []PathHopObservation
	ReturnHops         []PathHopObservation
	NATLeases          []PathNATLease
	IngressSourceRange netip.Prefix
}

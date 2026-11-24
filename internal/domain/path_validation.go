package domain

import "net/netip"

// PathPacketContext supplies the layer-3 fields for one frozen forwarding
// state. Length is the packet's size at the IP layer.
type PathPacketContext struct {
	ID          string     `json:"id"`
	Source      netip.Addr `json:"source"`
	Destination netip.Addr `json:"destination"`
	Length      uint32     `json:"length"`
}

type PathLinkKind string

const (
	PathLinkIP        PathLinkKind = "ip"
	PathLinkWireGuard PathLinkKind = "wireguard"
)

// PathHopObservation supplies the concrete next-hop, packet and link
// constraints for one selection in the inventory snapshot.
type PathHopObservation struct {
	Selection            ForwardingSelection `json:"selection"`
	ReceivingInterfaceID string              `json:"receivingInterfaceId"`
	Link                 PathLinkKind        `json:"link"`
	SelectedPrefix       netip.Prefix        `json:"selectedPrefix"`
	Gateway              netip.Addr          `json:"gateway,omitempty"`
	ConnectedPrefix      netip.Prefix        `json:"connectedPrefix,omitempty"`
	OutgoingMTU          uint32              `json:"outgoingMtu"`
	IncomingMTU          uint32              `json:"incomingMtu"`
	PeerOutboundAllowed  []netip.Prefix      `json:"peerOutboundAllowed,omitempty"`
	PeerInboundAllowed   []netip.Prefix      `json:"peerInboundAllowed,omitempty"`
	NATLeaseID           string              `json:"natLeaseId,omitempty"`
}

// PathNATLease identifies the observed owner of a layer-3 translation.
type PathNATLease struct {
	ID       string `json:"id"`
	TenantID string `json:"tenantId"`
	NodeID   string `json:"nodeId"`
}

// PathWitnessInput binds one selected forward and return path to layer-3
// observations. Inputs must come from consistent, verified inventory and
// ownership snapshots.
type PathWitnessInput struct {
	Trace              PathTraceInput       `json:"trace"`
	PacketContexts     []PathPacketContext  `json:"packetContexts"`
	ForwardHops        []PathHopObservation `json:"forwardHops"`
	ReturnHops         []PathHopObservation `json:"returnHops"`
	NATLeases          []PathNATLease       `json:"natLeases,omitempty"`
	IngressSourceRange netip.Prefix         `json:"ingressSourceRange"`
}

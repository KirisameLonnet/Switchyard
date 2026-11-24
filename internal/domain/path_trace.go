package domain

type PathAddressFamily string

const (
	PathIPv4 PathAddressFamily = "ipv4"
	PathIPv6 PathAddressFamily = "ipv6"
)

// ForwardingState identifies one caller-resolved packet context at a node.
// The opaque PacketContextID must change if relevant packet fields, including
// any NAT translation, change. RoutingContextID identifies the effective
// policy-routing and table context; interface IDs are native resource IDs,
// not display names. These IDs alone do not authenticate a subject or prove
// that a packet or link exists.
type ForwardingState struct {
	ID                 string            `json:"id"`
	TenantID           string            `json:"tenantId"`
	Family             PathAddressFamily `json:"family"`
	NodeID             string            `json:"nodeId"`
	IngressInterfaceID string            `json:"ingressInterfaceId"`
	RoutingContextID   string            `json:"routingContextId"`
	PacketContextID    string            `json:"packetContextId"`
}

type ForwardingSelectionKind string

const (
	ForwardSelected  ForwardingSelectionKind = "selected"
	ForwardNoRoute   ForwardingSelectionKind = "no-route"
	ForwardUnknown   ForwardingSelectionKind = "unknown"
	ForwardAmbiguous ForwardingSelectionKind = "ambiguous"
)

// ForwardingSelection is the caller-resolved outcome for one state. A chosen
// edge names its observed route, next hop, outgoing interface and existing
// link; the trace never chooses among candidate routes on its own.
type ForwardingSelection struct {
	StateID             string                  `json:"stateId"`
	Kind                ForwardingSelectionKind `json:"kind"`
	NextStateID         string                  `json:"nextStateId,omitempty"`
	RouteID             string                  `json:"routeId,omitempty"`
	NextHopID           string                  `json:"nextHopId,omitempty"`
	OutgoingInterfaceID string                  `json:"outgoingInterfaceId,omitempty"`
	LinkID              string                  `json:"linkId,omitempty"`
}

// PathSnapshotRef identifies the caller-claimed frozen source for one
// direction. Digest is checked only for format, not against snapshot bytes.
// Source and IDs are not authenticity evidence. The caller must verify the
// snapshot's integrity, provenance, freshness and authorization, as well as
// consistency between the forward and return snapshots.
type PathSnapshotRef struct {
	SourceID string `json:"sourceId"`
	Version  string `json:"version"`
	Digest   string `json:"digest"`
}

type DirectionalPathInput struct {
	StartStateID string          `json:"startStateId"`
	GoalStateID  string          `json:"goalStateId"`
	Snapshot     PathSnapshotRef `json:"snapshot"`
	// Complete is a caller assertion that missing state selections mean no
	// route in this scoped snapshot; it is not verified by the trace and does
	// not establish real network reachability.
	Complete   bool                  `json:"complete"`
	States     []ForwardingState     `json:"states"`
	Selections []ForwardingSelection `json:"selections"`
}

// PathTraceInput describes one fixed flow in one tenant and address family.
// Forward and Return are independently observed, including post-NAT context;
// opposite endpoint states must be on the same node. Matching endpoint nodes
// alone do not prove that the return flow belongs to the forwarded packet.
type PathTraceInput struct {
	TenantID string               `json:"tenantId"`
	Family   PathAddressFamily    `json:"family"`
	Forward  DirectionalPathInput `json:"forward"`
	Return   DirectionalPathInput `json:"return"`
}

type PathTraceStatus string

const (
	PathTraceArrived   PathTraceStatus = "topology-arrived"
	PathTraceNoPath    PathTraceStatus = "no-next-hop"
	PathTraceLoop      PathTraceStatus = "loop"
	PathTraceUnknown   PathTraceStatus = "unknown"
	PathTraceAmbiguous PathTraceStatus = "ambiguous"
)

// DirectionalPathTrace describes only the supplied graph, not a safe path.
// StateIDs and traversed selections preserve a witness and their source
// snapshot. AtStateID identifies the endpoint of the reported status. Arrival
// means the supplied goal waypoint was reached (including start equal to goal),
// not that a packet left an exit or returned to an ingress subject.
type DirectionalPathTrace struct {
	Status     PathTraceStatus
	AtStateID  string
	Snapshot   PathSnapshotRef
	StateIDs   []string
	Selections []ForwardingSelection
}

// PathTraceResult never proves classification, identity, NAT, AllowedIPs,
// MTU/PMTU, capabilities, runtime reachability or permission to install.
type PathTraceResult struct {
	TenantID string
	Family   PathAddressFamily
	Forward  DirectionalPathTrace
	Return   DirectionalPathTrace
}

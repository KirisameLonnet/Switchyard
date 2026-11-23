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
	ID                 string
	TenantID           string
	Family             PathAddressFamily
	NodeID             string
	IngressInterfaceID string
	RoutingContextID   string
	PacketContextID    string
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
	StateID             string
	Kind                ForwardingSelectionKind
	NextStateID         string
	RouteID             string
	NextHopID           string
	OutgoingInterfaceID string
	LinkID              string
}

// PathSnapshotRef identifies the caller-claimed frozen source for one
// direction. Digest is checked only for format, not against snapshot bytes.
// Source and IDs are not authenticity evidence. The caller must verify the
// snapshot's integrity, provenance, freshness and authorization, as well as
// consistency between the forward and return snapshots.
type PathSnapshotRef struct {
	SourceID string
	Version  string
	Digest   string
}

type DirectionalPathInput struct {
	StartStateID string
	GoalStateID  string
	Snapshot     PathSnapshotRef
	// Complete is a caller assertion that missing state selections mean no
	// route in this scoped snapshot; it is not verified by the trace and does
	// not establish real network reachability.
	Complete   bool
	States     []ForwardingState
	Selections []ForwardingSelection
}

// PathTraceInput describes one fixed flow in one tenant and address family.
// Forward and Return are independently observed, including post-NAT context;
// opposite endpoint states must be on the same node. Matching endpoint nodes
// alone do not prove that the return flow belongs to the forwarded packet.
type PathTraceInput struct {
	TenantID string
	Family   PathAddressFamily
	Forward  DirectionalPathInput
	Return   DirectionalPathInput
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

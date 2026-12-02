package compiler

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"switchyard/internal/domain"
)

const maxTopologySearchWork = 32768

var ErrTopologySearchLimit = errors.New("topology path search exceeds the compilation budget")

// TopologyEvidence refers to an observation authenticated by the graph
// producer. The planner evaluates it at the supplied snapshot time.
type TopologyEvidence struct {
	Snapshot  domain.PathSnapshotRef `json:"snapshot"`
	ExpiresAt time.Time              `json:"expiresAt"`
}

type TopologyEndpoint struct {
	Scope       domain.NodeRecoveryScope `json:"scope"`
	InterfaceID string                   `json:"interfaceId"`
}

// TopologyPeer must come from this endpoint's native observation. Remote is
// the peer it observed, independently of the other endpoint's evidence.
type TopologyPeer struct {
	Local          TopologyEndpoint `json:"local"`
	Remote         TopologyEndpoint `json:"remote"`
	Evidence       TopologyEvidence `json:"evidence"`
	MTU            uint32           `json:"mtu"`
	LocalKeyDigest string           `json:"localPublicKeySha256,omitempty"`
	PeerKeyDigest  string           `json:"peerPublicKeySha256,omitempty"`
	AllowedIPs     []netip.Prefix   `json:"allowedIps,omitempty"`
}

type TopologyLink struct {
	ID     string                   `json:"id"`
	Family domain.PathAddressFamily `json:"family"`
	Kind   domain.PathLinkKind      `json:"kind"`
	Peers  [2]TopologyPeer          `json:"peers"`
}

type TopologyState struct {
	ID               string           `json:"id"`
	Ingress          TopologyEndpoint `json:"ingress"`
	RoutingContextID string           `json:"routingContextId"`
}

// TopologyCandidate represents one resolved route alternative under a
// specific native preparation. Regions must describe every applicable
// lookup outcome under that preparation, including any conflicting lookup
// or translation. Competing observations of the same native preparation
// belong in the same Regions, not in separate alternatives.
type TopologyCandidate struct {
	Selection       domain.ForwardingSelection `json:"selection"`
	Evidence        TopologyEvidence           `json:"evidence"`
	SelectedPrefix  netip.Prefix               `json:"selectedPrefix"`
	Gateway         netip.Addr                 `json:"gateway,omitzero"`
	ConnectedPrefix netip.Prefix               `json:"connectedPrefix,omitzero"`
	Regions         []PathSelectionRegion      `json:"regions"`
}

type TopologyDirection struct {
	StartStateID string `json:"startStateId"`
	// All goals belong to the same endpoint scope. Separate states let the
	// destination router accept a proved path through different interfaces.
	GoalStateIDs []string            `json:"goalStateIds"`
	States       []TopologyState     `json:"states"`
	Candidates   []TopologyCandidate `json:"candidates"`
}

// TopologyClassifier is a complete observation of the role prefixes visible
// at one forward ingress. The graph producer must include other sources
// visible on the same interface and reject unmodeled translations.
type TopologyClassifier struct {
	Ingress  TopologyEndpoint           `json:"ingress"`
	Evidence TopologyEvidence           `json:"evidence"`
	Complete bool                       `json:"complete"`
	Sources  []domain.SourceObservation `json:"sources"`
}

type TopologyPathChoice struct {
	Forward []domain.ForwardingSelection `json:"forward"`
	Return  []domain.ForwardingSelection `json:"return"`
}

type TopologyPathRequest struct {
	TenantID           string                   `json:"tenantId"`
	SubjectID          string                   `json:"subjectId"`
	Family             domain.PathAddressFamily `json:"family"`
	Class              PacketClass              `json:"class"`
	IngressSourceRange netip.Prefix             `json:"ingressSourceRange"`
	PacketLength       uint32                   `json:"packetLength"`
	SnapshotTime       time.Time                `json:"snapshotTime"`
	Snapshot           domain.PathSnapshotRef   `json:"snapshot"`
	Forward            TopologyDirection        `json:"forward"`
	Return             TopologyDirection        `json:"return"`
	Links              []TopologyLink           `json:"links"`
	Classifiers        []TopologyClassifier     `json:"classifiers"`
	Previous           *TopologyPathChoice      `json:"previous,omitempty"`
}

type TopologyPathPlan struct {
	Choice       TopologyPathChoice       `json:"choice"`
	Witness      domain.PathWitnessInput  `json:"witness"`
	Observations PathClassObservations    `json:"observations"`
	Evidence     []domain.PathSnapshotRef `json:"evidence"`
	Reused       bool                     `json:"reused"`
}

type TopologyPathError struct {
	Direction string
	StateID   string
	LinkID    string
	Reason    string
}

func (e *TopologyPathError) Error() string {
	return fmt.Sprintf("%s: %s state %q link %q: %s", ErrUnverifiedPath, e.Direction, e.StateID, e.LinkID, e.Reason)
}

func (*TopologyPathError) Unwrap() error { return ErrUnverifiedPath }

// PlanTopologyPath chooses a pair of simple inter-router paths from one
// authenticated graph. A prior pair is kept if both paths remain valid.
// Otherwise choose shortest paths, ordering ties by stable native IDs. The
// caller authenticates and freezes the graph and independently proves the
// final exit, policy installation and any terminal address translation.
func PlanTopologyPath(request TopologyPathRequest) (TopologyPathPlan, error) {
	var empty TopologyPathPlan
	if !validPlanID(request.TenantID) || !validPlanID(request.SubjectID) || !validTopologySnapshot(request.Snapshot) || request.SnapshotTime.IsZero() ||
		(request.Family != domain.PathIPv4 && request.Family != domain.PathIPv6) || !validPacketClass(request.Class, request.Family) ||
		!pathFamilyPrefix(request.IngressSourceRange, request.Family) || !prefixCovers(request.IngressSourceRange, request.Class.Source) ||
		request.PacketLength < minimumPacketLength(request.Family) || request.PacketLength > 65535 ||
		exceedsTraceLimit(len(request.Forward.States), len(request.Return.States), MaxPathTraceStates) ||
		exceedsTraceLimit(len(request.Forward.Candidates), len(request.Return.Candidates), MaxPathTraceSelections) ||
		len(request.Links) > MaxPathTraceSelections || len(request.Classifiers) > MaxPathTraceStates {
		return empty, &TopologyPathError{Reason: "invalid scope, packet class, snapshot or graph size"}
	}
	if err := checkTopologyPayloadSize(request); err != nil {
		return empty, err
	}
	planner, err := newTopologyPlanner(request)
	if err != nil {
		return empty, err
	}
	forward, err := planner.graph("forward", request.Forward, request.Class)
	if err != nil {
		return empty, err
	}
	reverse, err := planner.graph("return", request.Return, reverseClass(request.Class))
	if err != nil {
		return empty, err
	}
	if forward.states[forward.start].Ingress.Scope != reverse.goalScope ||
		forward.goalScope != reverse.states[reverse.start].Ingress.Scope {
		return empty, &TopologyPathError{Reason: "forward and return endpoints do not correspond"}
	}
	var chosenForward, chosenReturn []*topologyHop
	if request.Previous != nil {
		chosenForward = forward.retain(request.Previous.Forward)
		chosenReturn = reverse.retain(request.Previous.Return)
	}
	reused := len(chosenForward) > 0 && len(chosenReturn) > 0
	if !reused {
		chosenForward, err = forward.shortest()
		if err != nil {
			return empty, err
		}
		chosenReturn, err = reverse.shortest()
		if err != nil {
			return empty, err
		}
	}
	return planner.result(forward, reverse, chosenForward, chosenReturn, reused)
}

type topologyPlanner struct {
	request     TopologyPathRequest
	links       map[string]TopologyLink
	classifiers map[TopologyEndpoint]TopologyClassifier
}

func newTopologyPlanner(request TopologyPathRequest) (topologyPlanner, error) {
	p := topologyPlanner{
		request: request, links: make(map[string]TopologyLink, len(request.Links)),
		classifiers: make(map[TopologyEndpoint]TopologyClassifier, len(request.Classifiers)),
	}
	for _, link := range request.Links {
		if _, exists := p.links[link.ID]; exists || !validPlanID(link.ID) || link.Family != request.Family {
			return topologyPlanner{}, &TopologyPathError{LinkID: link.ID, Reason: "duplicate or invalid link identity"}
		}
		p.links[link.ID] = link
	}
	for _, classifier := range request.Classifiers {
		if _, exists := p.classifiers[classifier.Ingress]; exists || !validTopologyEndpoint(classifier.Ingress, request.TenantID) {
			return topologyPlanner{}, &TopologyPathError{Reason: "duplicate or invalid source classifier scope"}
		}
		p.classifiers[classifier.Ingress] = classifier
	}
	return p, nil
}

func checkTopologyPayloadSize(request TopologyPathRequest) error {
	regions, sources, prefixes := 0, 0, 0
	for _, direction := range []TopologyDirection{request.Forward, request.Return} {
		for _, candidate := range direction.Candidates {
			if exceedsTraceLimit(regions, len(candidate.Regions), maxPathClassRegions) {
				return ErrTopologySearchLimit
			}
			regions += len(candidate.Regions)
		}
	}
	for _, classifier := range request.Classifiers {
		if len(classifier.Sources) > MaxSourceObservations || exceedsTraceLimit(sources, len(classifier.Sources), maxTopologySearchWork) {
			return ErrTopologySearchLimit
		}
		sources += len(classifier.Sources)
	}
	for _, link := range request.Links {
		for _, peer := range link.Peers {
			if exceedsTraceLimit(prefixes, len(peer.AllowedIPs), maxTopologySearchWork) {
				return ErrTopologySearchLimit
			}
			prefixes += len(peer.AllowedIPs)
		}
	}
	return nil
}

type topologyHop struct {
	hop      domain.PathHopObservation
	regions  []PathSelectionRegion
	evidence []domain.PathSnapshotRef
	problem  string
}

type topologyGraph struct {
	direction string
	start     string
	goals     map[string]bool
	goalScope domain.NodeRecoveryScope
	states    map[string]TopologyState
	adjacency map[string][]*topologyHop
	packet    domain.PathPacketContext
}

func (p topologyPlanner) graph(direction string, input TopologyDirection, class PacketClass) (topologyGraph, error) {
	g := topologyGraph{
		direction: direction, start: input.StartStateID,
		states: make(map[string]TopologyState, len(input.States)), adjacency: make(map[string][]*topologyHop),
		packet: domain.PathPacketContext{ID: direction, Source: class.Source.First, Destination: class.Destination.First, Length: p.request.PacketLength},
	}
	contexts := make(map[struct {
		ingress TopologyEndpoint
		routing string
	}]bool, len(input.States))
	for _, state := range input.States {
		key := struct {
			ingress TopologyEndpoint
			routing string
		}{state.Ingress, state.RoutingContextID}
		if _, exists := g.states[state.ID]; exists || contexts[key] || !validPlanID(state.ID) || !validPlanID(state.RoutingContextID) ||
			!validTopologyEndpoint(state.Ingress, p.request.TenantID) {
			return topologyGraph{}, &TopologyPathError{Direction: direction, StateID: state.ID, Reason: "duplicate or invalid forwarding state"}
		}
		g.states[state.ID] = state
		contexts[key] = true
	}
	start := g.states[g.start]
	if start.ID == "" || len(input.GoalStateIDs) == 0 || len(input.GoalStateIDs) >= len(g.states) {
		return topologyGraph{}, &TopologyPathError{Direction: direction, StateID: g.start, Reason: "distinct inter-router start and goal are required"}
	}
	g.goals = make(map[string]bool, len(input.GoalStateIDs))
	g.goalScope = g.states[input.GoalStateIDs[0]].Ingress.Scope
	for _, id := range input.GoalStateIDs {
		goal := g.states[id]
		if goal.ID == "" || g.goals[id] || goal.Ingress.Scope != g.goalScope || goal.Ingress.Scope.NodeID == start.Ingress.Scope.NodeID {
			return topologyGraph{}, &TopologyPathError{Direction: direction, StateID: id, Reason: "goal states must belong to the same distinct destination scope"}
		}
		g.goals[id] = true
	}
	classifierProblems := make(map[TopologyEndpoint]string)
	if direction == "forward" {
		for _, state := range input.States {
			if _, seen := classifierProblems[state.Ingress]; !seen {
				classifierProblems[state.Ingress] = p.classifierProblem(state.Ingress)
			}
		}
	}
	seen := make(map[domain.ForwardingSelection]bool, len(input.Candidates))
	type preparationKey struct{ state, digest string }
	preparations := make(map[preparationKey]bool, len(input.Candidates))
	for _, candidate := range input.Candidates {
		edge := candidate.Selection
		from, to := g.states[edge.StateID], g.states[edge.NextStateID]
		if seen[edge] || !validTopologySelection(edge) || from.ID == "" || to.ID == "" || from.Ingress.Scope.NodeID == to.Ingress.Scope.NodeID {
			return topologyGraph{}, &TopologyPathError{Direction: direction, StateID: edge.StateID, LinkID: edge.LinkID, Reason: "duplicate or invalid route alternative"}
		}
		seen[edge] = true
		if p.fresh(candidate.Evidence) {
			key := preparationKey{edge.StateID, candidate.Evidence.Snapshot.Digest}
			if preparations[key] {
				return topologyGraph{}, &TopologyPathError{Direction: direction, StateID: edge.StateID, LinkID: edge.LinkID, Reason: "conflicting alternatives share the same native preparation"}
			}
			preparations[key] = true
		}
		hop := p.prepareHop(candidate, from, to, class, g.packet)
		if hop.problem == "" && direction == "forward" {
			if from.ID == g.start && classifierProblems[from.Ingress] != "" {
				hop.problem = classifierProblems[from.Ingress]
			} else {
				hop.problem = classifierProblems[to.Ingress]
			}
			if hop.problem == "" {
				hop.evidence = append(hop.evidence, p.classifiers[from.Ingress].Evidence.Snapshot, p.classifiers[to.Ingress].Evidence.Snapshot)
			}
		}
		g.adjacency[edge.StateID] = append(g.adjacency[edge.StateID], &hop)
	}
	for _, hops := range g.adjacency {
		slices.SortFunc(hops, func(a, b *topologyHop) int {
			x, y := a.hop.Selection, b.hop.Selection
			xNext, yNext := g.states[x.NextStateID], g.states[y.NextStateID]
			return cmp.Or(cmp.Compare(xNext.Ingress.Scope.NodeID, yNext.Ingress.Scope.NodeID),
				cmp.Compare(x.OutgoingInterfaceID, y.OutgoingInterfaceID), cmp.Compare(xNext.Ingress.InterfaceID, yNext.Ingress.InterfaceID),
				cmp.Compare(x.LinkID, y.LinkID), cmp.Compare(x.NextHopID, y.NextHopID), cmp.Compare(x.RouteID, y.RouteID), cmp.Compare(x.NextStateID, y.NextStateID))
		})
	}
	return g, nil
}

func validTopologySelection(edge domain.ForwardingSelection) bool {
	return edge.Kind == domain.ForwardSelected && validPlanID(edge.RouteID) && validPlanID(edge.NextHopID) &&
		validPlanID(edge.OutgoingInterfaceID) && validPlanID(edge.LinkID)
}

func validTopologyEndpoint(endpoint TopologyEndpoint, tenant string) bool {
	return endpoint.Scope.TenantID == tenant && validPlanID(endpoint.Scope.NodeID) &&
		validPlanID(endpoint.Scope.NamespaceID) && validPlanID(endpoint.InterfaceID)
}

func validTopologySnapshot(snapshot domain.PathSnapshotRef) bool {
	return validPlanID(snapshot.SourceID) && validPlanID(snapshot.Version) && validPathDigest(snapshot.Digest)
}

func (p topologyPlanner) fresh(evidence TopologyEvidence) bool {
	return validTopologySnapshot(evidence.Snapshot) && p.request.SnapshotTime.Before(evidence.ExpiresAt)
}

package compiler

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"switchyard/internal/domain"
)

// ObservedTopologyRequest is an exact host class between a registered source
// and a selected existing exit. The caller resolves both endpoints and the
// candidate ID under current authority. It does not supply intermediate hops.
type ObservedTopologyRequest struct {
	TenantID          string              `json:"tenantId"`
	SubjectID         string              `json:"subjectId"`
	SourceCandidateID string              `json:"sourceCandidateId"`
	Origin            TopologyEndpoint    `json:"origin"`
	Exit              TopologyEndpoint    `json:"exit"`
	Class             PacketClass         `json:"class"`
	PacketLength      uint32              `json:"packetLength"`
	Previous          *TopologyPathChoice `json:"previous,omitempty"`
}

type ObservedTopologyPlan struct {
	TopologyPathPlan
	ForwardOrigin domain.InventoryForwardingSample
	ForwardExit   domain.InventoryForwardingSample
	ReturnExit    domain.InventoryForwardingSample
	ForwardScopes []domain.NodeRecoveryScope
	ReturnScopes  []domain.NodeRecoveryScope
	VerifiedUntil time.Time
}

type observedTopologyRoute struct {
	ingress, outgoing TopologyEndpoint
	sample            domain.InventoryForwardingSample
	evidence          TopologyEvidence
	sourceIdentity    bool
}

// PlanObservedTopologyPath derives forward and reverse candidates only from
// signed, current native lookups and independently verified WireGuard links.
// It plans a read-only witness. It does not allocate routes or certify delivery
// beyond the selected terminal interface.
func PlanObservedTopologyPath(authorityID string, now time.Time, request ObservedTopologyRequest, nodes []WireGuardTopologyNode) (ObservedTopologyPlan, error) {
	var empty ObservedTopologyPlan
	source, dest := request.Class.Source.First, request.Class.Destination.First
	family := domain.PathIPv6
	if source.Is4() {
		family = domain.PathIPv4
	}
	if request.Origin.Scope.NodeID == request.Exit.Scope.NodeID || !validTopologyEndpoint(request.Origin, request.TenantID) ||
		!validTopologyEndpoint(request.Exit, request.TenantID) || !validPathDigest(request.SourceCandidateID) || !validPlanID(request.SubjectID) ||
		!validPacketClass(request.Class, family) || request.Class.Source.Last != source || request.Class.Destination.Last != dest ||
		!source.IsGlobalUnicast() || !dest.IsGlobalUnicast() || source == dest {
		return empty, &TopologyPathError{Reason: "a distinct registered source, exit and exact host pair are required"}
	}
	links, err := DiscoverWireGuardTopologyLinks(authorityID, request.TenantID, family, now, nodes)
	if err != nil {
		return empty, err
	}
	routes, err := collectObservedRoutes(authorityID, now, request, nodes)
	if err != nil {
		return empty, err
	}
	forward, fExits, classifiers, err := observedTopologyDirection("forward", request.Class, family, request.SubjectID, request.Origin, request.Exit, routes, links)
	if err != nil {
		return empty, err
	}
	reply, rExits, _, err := observedTopologyDirection("return", reverseClass(request.Class), family, request.SubjectID, request.Exit, request.Origin, routes, links)
	if err != nil {
		return empty, err
	}
	frozen, _ := json.Marshal(struct {
		Forward     TopologyDirection
		Return      TopologyDirection
		Links       []TopologyLink
		Classifiers []TopologyClassifier
	}{forward, reply, links, classifiers})
	snapshot := domain.PathSnapshotRef{SourceID: "signed-native-topology", Version: "v1", Digest: policyDigest(frozen)}
	plan, err := PlanTopologyPath(TopologyPathRequest{TenantID: request.TenantID, SubjectID: request.SubjectID, Family: family, Class: request.Class,
		IngressSourceRange: netip.PrefixFrom(source, source.BitLen()), PacketLength: request.PacketLength,
		SnapshotTime: now, Snapshot: snapshot, Forward: forward, Return: reply, Links: links, Classifiers: classifiers, Previous: request.Previous})
	if err != nil {
		return empty, err
	}
	fExit := fExits[plan.Witness.Trace.Forward.GoalStateID]
	rExit := rExits[plan.Witness.Trace.Return.GoalStateID]
	until := minTopologyDeadline(fExit.evidence.ExpiresAt, rExit.evidence.ExpiresAt)
	var origin domain.InventoryForwardingSample
	for _, row := range routes {
		if row.ingress == request.Origin && row.sample.Source == source && row.sourceIdentity {
			origin = row.sample
		}
		if slices.Contains(plan.Evidence, row.evidence.Snapshot) {
			until = minTopologyDeadline(until, row.evidence.ExpiresAt)
		}
	}
	if origin.Model == domain.InventoryForwardingOPNsenseOriginModel &&
		(rExit.sample.Model != origin.Model || rExit.sample.OPNsense != origin.OPNsense) {
		return empty, &TopologyPathError{Direction: "return", Reason: "the PF reply does not match the selected source rule and gateway"}
	}
	if origin.Model == domain.InventoryForwardingOPNsensePreparedModel &&
		(rExit.sample.Model != origin.Model || rExit.sample.PreparedOPNsense != origin.PreparedOPNsense) {
		return empty, &TopologyPathError{Direction: "return", Reason: "the PF reply does not match the proposed source rule and gateway"}
	}
	for _, edge := range links {
		for _, peer := range edge.Peers {
			if slices.Contains(plan.Evidence, peer.Evidence.Snapshot) {
				until = minTopologyDeadline(until, peer.Evidence.ExpiresAt)
			}
		}
	}
	plan.Evidence = append(plan.Evidence, fExit.evidence.Snapshot, rExit.evidence.Snapshot)
	return ObservedTopologyPlan{TopologyPathPlan: plan, ForwardOrigin: origin, ForwardExit: fExit.sample, ReturnExit: rExit.sample, VerifiedUntil: until,
		ForwardScopes: observedTopologyScopes(plan.Witness.Trace.Forward, forward.States),
		ReturnScopes:  observedTopologyScopes(plan.Witness.Trace.Return, reply.States)}, nil
}

func observedTopologyScopes(trace domain.DirectionalPathInput, states []TopologyState) []domain.NodeRecoveryScope {
	byID := make(map[string]domain.NodeRecoveryScope, len(states))
	for _, state := range states {
		byID[state.ID] = state.Ingress.Scope
	}
	out := make([]domain.NodeRecoveryScope, 0, len(trace.States))
	for _, state := range trace.States {
		out = append(out, byID[state.ID])
	}
	return out
}

func collectObservedRoutes(authorityID string, now time.Time, request ObservedTopologyRequest, nodes []WireGuardTopologyNode) ([]observedTopologyRoute, error) {
	source, dest := request.Class.Source.First, request.Class.Destination.First
	type routeKey struct {
		ingress TopologyEndpoint
		source  netip.Addr
	}
	index := map[routeKey]observedTopologyRoute{}
	for _, node := range nodes {
		if !node.Catalog.Complete {
			continue
		}
		for _, view := range node.Catalog.Observations {
			if view.Freshness != domain.InventoryFresh || view.LastObservation == nil {
				continue
			}
			proof := view.LastObservation
			o := proof.Observation
			if !o.FreshAt(now) || (o.Source.Kind != domain.InventoryLinuxNetlink && o.Source.Kind != domain.InventoryOpenWrtNetifd && o.Source.Kind != domain.InventoryOPNsenseConfigd) {
				continue
			}
			if o.Source.Kind == domain.InventoryOpenWrtNetifd && o.Scope.NodeRecoveryScope != request.Exit.Scope {
				continue
			}
			if o.Source.Kind == domain.InventoryOPNsenseConfigd && o.Scope.NodeRecoveryScope != request.Origin.Scope {
				continue
			}
			// The link discovery pass has already checked signature, epoch,
			// generation and the independently registered key for this view.
			interfaces := map[string]domain.InventoryInterface{}
			for _, iface := range o.Snapshot.Interfaces {
				ifaceRef := domain.InventoryInterfaceReference{Scope: o.Scope, Source: o.Source, InterfaceID: iface.InterfaceID}
				if verifiedWireGuardConfirmation(authorityID, o, iface, ifaceRef, node.Catalog.InterfaceIdentities[ifaceRef.Digest()]) != nil {
					interfaces[iface.InterfaceID] = iface
				}
			}
			for _, sample := range o.Snapshot.Forwarding {
				if !sample.MatchesSource(o.Source.Kind) {
					continue
				}
				if o.Source.Kind == domain.InventoryOpenWrtNetifd {
					if sample.Source == source && sample.OutgoingID != request.Exit.InterfaceID ||
						sample.Source == dest && sample.IngressID != request.Exit.InterfaceID {
						continue
					}
				}
				if o.Source.Kind == domain.InventoryOPNsenseConfigd {
					if !pfSampleCoversClass(sample, request.Class) ||
						sample.Source == source && sample.IngressID != request.Origin.InterfaceID ||
						sample.Source == dest && sample.OutgoingID != request.Origin.InterfaceID {
						continue
					}
				}
				if sample.Source != source || sample.Destination != dest {
					if sample.Source != dest || sample.Destination != source {
						continue
					}
				}
				if interfaces[sample.IngressID].InterfaceID == "" || interfaces[sample.OutgoingID].InterfaceID == "" {
					continue
				}
				scope := o.Scope.NodeRecoveryScope
				from := TopologyEndpoint{Scope: scope, InterfaceID: sample.IngressID}
				to := TopologyEndpoint{Scope: scope, InterfaceID: sample.OutgoingID}
				digest := policyDigest(marshalObservedTopology(proof))
				ref := domain.PathSnapshotRef{SourceID: "inventory-fib-" + digest, Version: o.BootID + "/" + strconv.FormatUint(o.Sequence, 10), Digest: digest}
				row := observedTopologyRoute{ingress: from, outgoing: to, sample: sample,
					evidence: TopologyEvidence{Snapshot: ref, ExpiresAt: o.Time().Add(domain.InventorySnapshotLifetime)}}
				if from == request.Origin && sample.Source == source {
					row.sourceIdentity = observedSourceIdentity(o.Snapshot.Clients, from.InterfaceID, request.SourceCandidateID, source)
				}
				key := routeKey{from, sample.Source}
				current, found := index[key]
				if found && (current.sample != row.sample || current.sourceIdentity != row.sourceIdentity) {
					return nil, &TopologyPathError{StateID: sample.IngressID, Reason: "inconsistent native forwarding or source evidence"}
				}
				if !found || row.evidence.ExpiresAt.After(current.evidence.ExpiresAt) || row.evidence.ExpiresAt.Equal(current.evidence.ExpiresAt) && row.evidence.Snapshot.Digest < current.evidence.Snapshot.Digest {
					index[key] = row
				}
			}
		}
	}
	out := make([]observedTopologyRoute, 0, len(index))
	for _, row := range index {
		out = append(out, row)
	}
	slices.SortFunc(out, func(a, b observedTopologyRoute) int {
		if a.sample.Source != b.sample.Source {
			return a.sample.Source.Compare(b.sample.Source)
		}
		return compareTopologyEndpoint(a.ingress, b.ingress)
	})
	return out, nil
}

func pfSampleCoversClass(sample domain.InventoryForwardingSample, class PacketClass) bool {
	protocol, port := sample.OPNsenseTransport()
	return protocol != 0 && len(class.Protocols) == 1 && class.Protocols[0] == uint16(protocol) &&
		class.Ports != nil && class.Ports.First == port && class.Ports.Last == port
}

func observedSourceIdentity(census *domain.InventoryClientCensus, iface, id string, source netip.Addr) bool {
	if census == nil || !census.Complete || !slices.Contains(census.Interfaces, iface) {
		return false
	}
	var found bool
	for _, client := range census.Clients {
		if client.InterfaceID != iface {
			continue
		}
		for _, raw := range client.Addresses {
			prefix, err := netip.ParsePrefix(raw)
			if err != nil || !prefix.Contains(source) {
				continue
			}
			if found || client.CandidateID != id || client.Visibility != domain.SubjectIndividual || client.State == "conflict" ||
				prefix.Bits() != source.BitLen() || (client.State != "observed" && client.State != "recent-handshake") {
				return false
			}
			found = true
		}
	}
	return found
}

func observedTopologyDirection(direction string, class PacketClass, family domain.PathAddressFamily, subject string, origin, exit TopologyEndpoint,
	rows []observedTopologyRoute, links []TopologyLink,
) (TopologyDirection, map[string]observedTopologyRoute, []TopologyClassifier, error) {
	out := TopologyDirection{}
	byIngress := map[TopologyEndpoint]TopologyState{}
	goals := map[string]observedTopologyRoute{}
	var classifiers []TopologyClassifier
	for _, row := range rows {
		if row.sample.Source != class.Source.First || row.sample.Destination != class.Destination.First {
			continue
		}
		contextID := "fib-" + strconv.FormatUint(uint64(row.sample.Table), 10)
		state := TopologyState{ID: "native-" + policyDigest(marshalObservedTopology([]any{row.ingress, contextID})), Ingress: row.ingress, RoutingContextID: contextID}
		if row.ingress == origin {
			if direction == "forward" && !row.sourceIdentity {
				return out, nil, nil, &TopologyPathError{Direction: direction, StateID: state.ID, Reason: "registered device source is missing, shared or uncertain at the selected ingress"}
			}
			out.StartStateID = state.ID
		}
		if row.ingress.Scope == exit.Scope && row.outgoing == exit {
			out.GoalStateIDs = append(out.GoalStateIDs, state.ID)
			goals[state.ID] = row
		}
		out.States = append(out.States, state)
		byIngress[row.ingress] = state
		if direction == "forward" {
			classifiers = append(classifiers, TopologyClassifier{Ingress: row.ingress, Evidence: row.evidence, Complete: true,
				Sources: []domain.SourceObservation{{TenantID: row.ingress.Scope.TenantID, NodeID: row.ingress.Scope.NodeID,
					IngressInterfaceID: row.ingress.InterfaceID, Family: family, SubjectID: subject, SourceID: row.evidence.Snapshot.SourceID,
					Status: domain.SourceObservationKnown, Prefix: netip.PrefixFrom(class.Source.First, class.Source.First.BitLen())}}})
		}
	}
	if out.StartStateID == "" || len(out.GoalStateIDs) == 0 {
		return out, nil, nil, &TopologyPathError{Direction: direction, Reason: "fresh native forwarding, source-preserving transit or terminal exit evidence is missing"}
	}
	for _, row := range rows {
		from, exists := byIngress[row.ingress]
		if !exists || row.sample.Source != class.Source.First ||
			row.sample.Gateway.IsValid() && !row.sample.MatchesSource(domain.InventoryOPNsenseConfigd) {
			continue
		}
		var connected netip.Prefix
		if row.sample.Gateway.IsValid() {
			next, source := row.sample.OPNsense.NextHop, row.sample.OPNsense.Rule.Rule.Source
			if row.sample.Model == domain.InventoryForwardingOPNsensePreparedModel {
				next, source = row.sample.PreparedOPNsense.NextHop, row.sample.PreparedOPNsense.Return.Destination
			}
			if row.sample.Source != source {
				continue // The PF reply terminates in the local FIB, outside the inter-node graph.
			}
			connected = next.Prefix
		}
		for _, link := range links {
			for _, peer := range link.Peers {
				to, found := byIngress[peer.Remote]
				if !found || peer.Local != row.outgoing ||
					!peerAllows(family, peer.AllowedIPs, class.Destination.First) {
					continue
				}
				semantic := row.sample
				semantic.NativeSHA256 = ""
				semantic.OPNsense = domain.InventoryOPNsensePath{}
				semantic.PreparedOPNsense = domain.InventoryOPNsensePreparedPath{}
				routeID := "native-fib-" + policyDigest(marshalObservedTopology([]any{row.ingress, semantic}))
				selection := domain.ForwardingSelection{StateID: from.ID, Kind: domain.ForwardSelected,
					NextStateID: to.ID, RouteID: routeID, NextHopID: peer.PeerKeyDigest, OutgoingInterfaceID: row.outgoing.InterfaceID, LinkID: link.ID}
				out.Candidates = append(out.Candidates, TopologyCandidate{Selection: selection, Evidence: row.evidence,
					SelectedPrefix: row.sample.Prefix, Gateway: row.sample.Gateway, ConnectedPrefix: connected,
					Regions: []PathSelectionRegion{{Packets: class, Selection: selection}}})
			}
		}
	}
	return out, goals, classifiers, nil
}

func marshalObservedTopology(value any) []byte {
	raw, _ := json.Marshal(value)
	return raw
}

func minTopologyDeadline(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

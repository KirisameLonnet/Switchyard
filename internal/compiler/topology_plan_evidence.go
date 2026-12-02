package compiler

import (
	"net/netip"
	"slices"

	"switchyard/internal/domain"
)

func (p topologyPlanner) classifierProblem(ingress TopologyEndpoint) string {
	classifier, found := p.classifiers[ingress]
	if !found || !classifier.Complete || !p.fresh(classifier.Evidence) {
		return "source identity observation is missing, incomplete or expired"
	}
	var own []netip.Prefix
	conflict := false
	source := p.request.Class.Source
	for _, observation := range classifier.Sources {
		if observation.TenantID != ingress.Scope.TenantID || observation.NodeID != ingress.Scope.NodeID ||
			observation.IngressInterfaceID != ingress.InterfaceID || observation.Family != p.request.Family ||
			!validPlanID(observation.SubjectID) || !validPlanID(observation.SourceID) ||
			observation.Status != domain.SourceObservationKnown || !pathFamilyPrefix(observation.Prefix, p.request.Family) {
			return "source identity observation is unknown or out of scope"
		}
		if observation.SubjectID == p.request.SubjectID {
			own = append(own, observation.Prefix)
			continue
		}
		prefix := observation.Prefix
		conflict = conflict || prefix.Contains(source.First) || prefix.Contains(source.Last) || withinClass(source, prefix.Addr())
	}
	if conflict {
		return "source addresses are shared by different roles at this ingress"
	}
	if !domain.PrefixesCoverAddressRange(own, source.First, source.Last) {
		return "source identity does not cover the whole class at this ingress"
	}
	return ""
}

func (p topologyPlanner) prepareHop(candidate TopologyCandidate, from, to TopologyState, class PacketClass, packet domain.PathPacketContext) topologyHop {
	selection := candidate.Selection
	result := topologyHop{hop: domain.PathHopObservation{Selection: selection}}
	if !p.fresh(candidate.Evidence) {
		result.problem = "route preparation evidence is missing or expired"
		return result
	}
	link, found := p.links[selection.LinkID]
	sender := TopologyEndpoint{Scope: from.Ingress.Scope, InterfaceID: selection.OutgoingInterfaceID}
	local, remote, ok := p.linkPeers(link, sender, to.Ingress)
	if !found || !ok {
		result.problem = "reciprocal native link evidence is missing, invalid or expired"
		return result
	}
	for _, region := range candidate.Regions {
		if region.Selection.StateID != from.ID || !validPacketClass(region.Packets, p.request.Family) || !validRegionTranslation(region, p.request.Family) {
			result.problem = "invalid regional selection observation"
			return result
		}
	}
	if !regionsSelectClass(candidate.Regions, class, selection, AddressTranslation{}) {
		result.problem = "regional observations do not select the whole class without address translation"
		return result
	}
	hop := domain.PathHopObservation{
		Selection: selection, ReceivingInterfaceID: to.Ingress.InterfaceID, Link: link.Kind,
		SelectedPrefix: candidate.SelectedPrefix, Gateway: candidate.Gateway, ConnectedPrefix: candidate.ConnectedPrefix,
		OutgoingMTU: local.MTU, IncomingMTU: remote.MTU, PeerOutboundAllowed: local.AllowedIPs, PeerInboundAllowed: remote.AllowedIPs,
	}
	if reason := validateHopObservation(p.request.Family, hop, packet, packet); reason != "" {
		result.problem = reason
		return result
	}
	if !hopCoversClass(hop, class) {
		result.problem = "route prefix, adjacency or AllowedIPs do not cover the full class"
		return result
	}
	result.hop = hop
	result.regions = candidate.Regions
	result.evidence = []domain.PathSnapshotRef{candidate.Evidence.Snapshot, local.Evidence.Snapshot, remote.Evidence.Snapshot}
	return result
}

func (p topologyPlanner) linkPeers(link TopologyLink, sender, receiver TopologyEndpoint) (TopologyPeer, TopologyPeer, bool) {
	local, remote := link.Peers[0], link.Peers[1]
	if local.Local == receiver {
		local, remote = remote, local
	}
	if local.Local != sender || remote.Local != receiver || local.Remote != receiver || remote.Remote != sender ||
		!p.fresh(local.Evidence) || !p.fresh(remote.Evidence) || local.Evidence.Snapshot.Digest == remote.Evidence.Snapshot.Digest ||
		local.MTU > 65535 || remote.MTU > 65535 {
		return TopologyPeer{}, TopologyPeer{}, false
	}
	switch link.Kind {
	case domain.PathLinkIP:
		if local.LocalKeyDigest != "" || remote.LocalKeyDigest != "" || local.PeerKeyDigest != "" || remote.PeerKeyDigest != "" {
			return TopologyPeer{}, TopologyPeer{}, false
		}
	case domain.PathLinkWireGuard:
		if !validPathDigest(local.LocalKeyDigest) || !validPathDigest(remote.LocalKeyDigest) || local.LocalKeyDigest == remote.LocalKeyDigest ||
			local.LocalKeyDigest != remote.PeerKeyDigest || remote.LocalKeyDigest != local.PeerKeyDigest {
			return TopologyPeer{}, TopologyPeer{}, false
		}
	default:
		return TopologyPeer{}, TopologyPeer{}, false
	}
	return local, remote, true
}

func (p topologyPlanner) result(forward, reverse topologyGraph, chosenForward, chosenReturn []*topologyHop, reused bool) (TopologyPathPlan, error) {
	path, forwardHops, forwardRegions := forward.witness(p.request, chosenForward)
	reply, returnHops, returnRegions := reverse.witness(p.request, chosenReturn)
	witness := domain.PathWitnessInput{
		Trace:          domain.PathTraceInput{TenantID: p.request.TenantID, Family: p.request.Family, Forward: path, Return: reply},
		PacketContexts: []domain.PathPacketContext{forward.packet, reverse.packet},
		ForwardHops:    forwardHops, ReturnHops: returnHops, IngressSourceRange: p.request.IngressSourceRange,
	}
	observations := PathClassObservations{Forward: forwardRegions, Return: returnRegions}
	if _, err := ValidateClassPathWitness(p.request.Class, witness, observations); err != nil {
		return TopologyPathPlan{}, err
	}
	seen := map[domain.PathSnapshotRef]bool{p.request.Snapshot: true}
	evidence := []domain.PathSnapshotRef{p.request.Snapshot}
	for _, direction := range [][]*topologyHop{chosenForward, chosenReturn} {
		for _, hop := range direction {
			for _, ref := range hop.evidence {
				if !seen[ref] {
					evidence = append(evidence, ref)
					seen[ref] = true
				}
			}
		}
	}
	return TopologyPathPlan{
		Choice:  TopologyPathChoice{Forward: slices.Clone(path.Selections), Return: slices.Clone(reply.Selections)},
		Witness: witness, Observations: observations, Evidence: evidence, Reused: reused,
	}, nil
}

func (g topologyGraph) witness(request TopologyPathRequest, path []*topologyHop) (domain.DirectionalPathInput, []domain.PathHopObservation, []PathSelectionRegion) {
	input := domain.DirectionalPathInput{StartStateID: g.start, GoalStateID: path[len(path)-1].hop.Selection.NextStateID, Snapshot: request.Snapshot, Complete: true}
	state := func(id string) domain.ForwardingState {
		s := g.states[id]
		return domain.ForwardingState{ID: id, TenantID: request.TenantID, Family: request.Family, NodeID: s.Ingress.Scope.NodeID,
			IngressInterfaceID: s.Ingress.InterfaceID, RoutingContextID: s.RoutingContextID, PacketContextID: g.packet.ID}
	}
	input.States = append(input.States, state(g.start))
	var hops []domain.PathHopObservation
	var regions []PathSelectionRegion
	for _, selected := range path {
		hop := selected.hop
		hop.PeerOutboundAllowed = slices.Clone(hop.PeerOutboundAllowed)
		hop.PeerInboundAllowed = slices.Clone(hop.PeerInboundAllowed)
		hops = append(hops, hop)
		input.States = append(input.States, state(hop.Selection.NextStateID))
		input.Selections = append(input.Selections, hop.Selection)
		for _, region := range selected.regions {
			region.Packets.Protocols = slices.Clone(region.Packets.Protocols)
			if ports := region.Packets.Ports; ports != nil {
				clone := *ports
				region.Packets.Ports = &clone
			}
			regions = append(regions, region)
		}
	}
	return input, hops, regions
}

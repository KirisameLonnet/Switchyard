package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"switchyard/internal/domain"
)

// LinuxReturnAttachment supplies the otherwise unobserved final leg from a
// local Linux ingress to its original source. The two directions are bound
// to the same exact routed flow and the original policy ingress context.
type LinuxReturnAttachment struct {
	RouteIndex uint32                   `json:"routeIndex"`
	Ingress    domain.ForwardingState   `json:"ingress"`
	Witness    domain.PathWitnessInput  `json:"witness"`
	Peers      []LinuxPFReturnReference `json:"peers"`
	LinuxPeers []LinuxReturnReference   `json:"linuxPeers,omitempty"`
}

type LinuxReturnReference struct {
	Provider    RouteScope `json:"provider"`
	ProofDigest string     `json:"proofSha256"`
}

type LinuxPFReturnReference struct {
	Provider    RouteScope `json:"provider"`
	RuleUUID    string     `json:"ruleUuid"`
	ProofDigest string     `json:"proofSha256"`
}

func comparePFReturnReference(a, b LinuxPFReturnReference) int {
	if order := compareHostScopes(a.Provider, b.Provider); order != 0 {
		return order
	}
	if order := strings.Compare(a.RuleUUID, b.RuleUUID); order != 0 {
		return order
	}
	return strings.Compare(a.ProofDigest, b.ProofDigest)
}

func attachmentPath(tenant string, plan LinuxStagedPlan, a LinuxReturnAttachment) (domain.PathTraceResult, []domain.ForwardingState, []domain.ForwardingState, bool) {
	var empty domain.PathTraceResult
	i := uint64(a.RouteIndex)
	if plan.Return == nil || i >= uint64(len(plan.Program.Routes)) || i >= uint64(len(plan.Paths)) {
		return empty, nil, nil, false
	}
	route := plan.Program.Routes[i]
	gateway, via := plan.Return.GatewayForRoute(int(i))
	if !via || route.Source != route.LastSource() || route.Destination != route.LastDestination() || len(a.Witness.NATLeases) != 0 ||
		len(plan.Paths[i].Forward.StateIDs) == 0 || a.Ingress.ID != plan.Paths[i].Forward.StateIDs[0] || a.Ingress.NodeID != plan.Program.NodeID ||
		a.Ingress.TenantID != tenant || a.Ingress.IngressInterfaceID != route.Ingress || !validPlanID(a.Ingress.RoutingContextID) ||
		a.Witness.Trace.TenantID != tenant {
		return empty, nil, nil, false
	}
	trace, err := ValidatePathWitness(a.Witness)
	if err != nil {
		return empty, nil, nil, false
	}
	forward, first, err := orderedPathStates(plan.scope(), a.Witness.Trace.Forward, trace.Forward)
	if err != nil || first != 0 || len(forward) < 3 || len(trace.Forward.Selections)+1 != len(forward) {
		return empty, nil, nil, false
	}
	reverse, last, err := orderedPathStates(plan.scope(), a.Witness.Trace.Return, trace.Return)
	if err != nil || last != len(reverse)-1 || len(reverse) < 3 {
		return empty, nil, nil, false
	}
	start, goal := forward[0], reverse[last]
	if start.IngressInterfaceID != route.Egress || start.RoutingContextID != plan.Return.RoutingContext ||
		goal.IngressInterfaceID != route.Ingress || goal.RoutingContextID != a.Ingress.RoutingContextID {
		return empty, nil, nil, false
	}
	packetMatches := func(state domain.ForwardingState, reply bool) bool {
		return slices.ContainsFunc(a.Witness.PacketContexts, func(packet domain.PathPacketContext) bool {
			source, destination := route.Source, route.Destination
			if reply {
				source, destination = destination, source
			}
			return packet.ID == state.PacketContextID && packet.Source == source && packet.Destination == destination && packet.Length >= route.MaxPacketBytes
		})
	}
	if !packetMatches(start, true) || !packetMatches(reverse[0], false) {
		return empty, nil, nil, false
	}
	edge := trace.Forward.Selections[0]
	if edge.OutgoingInterfaceID != route.Ingress || !slices.ContainsFunc(a.Witness.ForwardHops, func(hop domain.PathHopObservation) bool {
		return hop.Selection == edge && hop.ReceivingInterfaceID == forward[1].IngressInterfaceID && hop.Link == domain.PathLinkIP && hop.NATLeaseID == "" &&
			hop.SelectedPrefix == plan.Return.Prefixes[i] && hop.Gateway == gateway.Gateway && hop.ConnectedPrefix == gateway.GatewayPrefix
	}) {
		return empty, nil, nil, false
	}
	return trace, forward, reverse, true
}

func (plan LinuxStagedPlan) validReturnAttachments(tenant string, steps []domain.NativePlanStep) bool {
	if plan.Return == nil {
		return len(plan.ReturnAttachments) == 0
	}
	if len(plan.ReturnAttachments) != len(plan.Return.Gateways) {
		return false
	}
	localReturn := mixedStageID(RoutePlatformLinux, mixedStageRef{plan.scope(), domain.PrepareReturn})
	localActive := mixedStageID(RoutePlatformLinux, mixedStageRef{plan.scope(), domain.ActivateIngress})
	returnIndex := slices.IndexFunc(steps, func(step domain.NativePlanStep) bool { return step.ID == localReturn })
	activeIndex := slices.IndexFunc(steps, func(step domain.NativePlanStep) bool { return step.ID == localActive })
	for i, a := range plan.ReturnAttachments {
		if a.RouteIndex != plan.Return.Gateways[i].RouteIndex || returnIndex < 0 || activeIndex < 0 {
			return false
		}
		_, forward, reverse, ok := attachmentPath(tenant, plan, a)
		if !ok || len(a.Peers)+len(a.LinuxPeers) == 0 {
			return false
		}
		providers := make(map[string]RouteScope, len(a.Peers))
		for j, peer := range a.Peers {
			if !validPlanID(peer.Provider.NodeID) || !validPlanID(peer.Provider.NamespaceID) || !validPlanID(peer.RuleUUID) || !validPathDigest(peer.ProofDigest) ||
				j > 0 && comparePFReturnReference(a.Peers[j-1], peer) >= 0 {
				return false
			}
			if previous, found := providers[peer.Provider.NodeID]; found && previous != peer.Provider {
				return false
			}
			providers[peer.Provider.NodeID] = peer.Provider
			ready := mixedStageID(RoutePlatformOPNsense, mixedStageRef{peer.Provider, domain.PrepareReturn})
			protect := mixedStageID(RoutePlatformOPNsense, mixedStageRef{peer.Provider, domain.ProtectIngress})
			if !slices.Contains(steps[returnIndex].Prerequisites, ready) || !slices.Contains(steps[activeIndex].Prerequisites, protect) {
				return false
			}
		}
		for j, peer := range a.LinuxPeers {
			if !validPlanID(peer.Provider.NodeID) || !validPlanID(peer.Provider.NamespaceID) || !validPathDigest(peer.ProofDigest) ||
				j > 0 && compareHostScopes(a.LinuxPeers[j-1].Provider, peer.Provider) >= 0 {
				return false
			}
			if _, found := providers[peer.Provider.NodeID]; found {
				return false
			}
			providers[peer.Provider.NodeID] = peer.Provider
			ready := mixedStageID(RoutePlatformLinux, mixedStageRef{peer.Provider, domain.PrepareReturn})
			protect := mixedStageID(RoutePlatformLinux, mixedStageRef{peer.Provider, domain.ProtectIngress})
			providerActive := mixedStageID(RoutePlatformLinux, mixedStageRef{peer.Provider, domain.ActivateIngress})
			providerIndex := slices.IndexFunc(steps, func(step domain.NativePlanStep) bool { return step.ID == providerActive })
			if !slices.Contains(steps[returnIndex].Prerequisites, ready) || !slices.Contains(steps[activeIndex].Prerequisites, protect) ||
				providerIndex < 0 || !slices.Contains(steps[providerIndex].Prerequisites, localActive) {
				return false
			}
		}
		if len(providers) != len(forward)-2 || len(providers) != len(reverse)-2 {
			return false
		}
		for _, direction := range [][]domain.ForwardingState{forward[1 : len(forward)-1], reverse[1 : len(reverse)-1]} {
			seen := map[string]bool{}
			for _, state := range direction {
				if _, found := providers[state.NodeID]; !found || seen[state.NodeID] {
					return false
				}
				seen[state.NodeID] = true
			}
		}
	}
	return true
}

func pfReturnProofDigest(path OPNsenseReturnPath) (string, error) {
	raw, err := json.Marshal(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func bindLinuxReturnAttachments(tenant string, plan *LinuxStagedPlan, capability *linuxReturnCapability,
	local []domain.PathWitnessInput, pf []OPNsenseStagedPlan, graph mixedStageGraph,
	linux []LinuxStagedPlan, capabilities map[compileNodeScope]hostNodeCapability,
) error {
	if plan.Return == nil || len(plan.Return.Gateways) == 0 {
		return nil
	}
	if capability == nil || len(local) != len(plan.Program.Routes) {
		return mixedPathDiagnostic(plan.scope(), "routed Linux return has no original ingress witnesses")
	}
	for _, gateway := range plan.Return.Gateways {
		route := plan.Program.Routes[gateway.RouteIndex]
		if route.Source != route.LastSource() || route.Destination != route.LastDestination() {
			return CompileDiagnostic{Code: "unsupported-capability", NodeID: plan.Program.NodeID, Field: "capabilities.linux.nodes.return.attachments",
				Details: "routed Linux source attachments currently require exact host pairs"}
		}
		original, ok := startPathState(local[gateway.RouteIndex].Trace.Forward)
		if !ok {
			return ErrInvalidPlan
		}
		var chosen *LinuxReturnAttachment
		for _, witness := range capability.Attachments {
			candidate := LinuxReturnAttachment{RouteIndex: gateway.RouteIndex, Ingress: original, Witness: witness}
			if _, _, _, ok := attachmentPath(tenant, *plan, candidate); !ok {
				continue
			}
			if chosen != nil {
				return mixedPathDiagnostic(plan.scope(), "routed Linux return attachment is ambiguous")
			}
			chosen = &candidate
		}
		if chosen == nil {
			return mixedPathDiagnostic(plan.scope(), "routed Linux return requires a complete matching exact-host attachment witness")
		}
		peers, err := attachmentPFReferences(tenant, *plan, *chosen, pf, linux)
		if err != nil {
			return err
		}
		chosen.Peers = peers
		chosen.LinuxPeers, err = bindAttachmentLinuxReferences(tenant, *plan, *chosen, linux, pf, capabilities)
		if err != nil {
			return err
		}
		for _, peer := range peers {
			graph.add(mixedStageRef{plan.scope(), domain.PrepareReturn}, mixedStageRef{peer.Provider, domain.PrepareReturn})
			graph.add(mixedStageRef{plan.scope(), domain.ActivateIngress}, mixedStageRef{peer.Provider, domain.ProtectIngress})
		}
		for _, peer := range chosen.LinuxPeers {
			graph.add(mixedStageRef{plan.scope(), domain.PrepareReturn}, mixedStageRef{peer.Provider, domain.PrepareReturn})
			graph.add(mixedStageRef{plan.scope(), domain.ActivateIngress}, mixedStageRef{peer.Provider, domain.ProtectIngress})
		}
		plan.ReturnAttachments = append(plan.ReturnAttachments, *chosen)
	}
	return nil
}

func sameAttachmentState(a, b domain.ForwardingState) bool {
	return a.TenantID == b.TenantID && a.Family == b.Family && a.NodeID == b.NodeID &&
		a.IngressInterfaceID == b.IngressInterfaceID && a.RoutingContextID == b.RoutingContextID
}

func selectedAttachmentHop(hops []domain.PathHopObservation, edge domain.ForwardingSelection, peer domain.ForwardingState) (domain.PathHopObservation, bool) {
	var selected domain.PathHopObservation
	found := false
	for _, hop := range hops {
		if hop.Selection != edge || hop.ReceivingInterfaceID != peer.IngressInterfaceID || hop.Link != domain.PathLinkIP || hop.NATLeaseID != "" {
			continue
		}
		if found {
			return domain.PathHopObservation{}, false
		}
		selected, found = hop, true
	}
	return selected, found
}

// Every PF provider on an exact-host attachment must supply both the compiled
// return proof and the original direction's unique native gateway candidate.
func attachmentPFReferences(tenant string, plan LinuxStagedPlan, a LinuxReturnAttachment, pf []OPNsenseStagedPlan, linux []LinuxStagedPlan) ([]LinuxPFReturnReference, error) {
	failure := mixedPathDiagnostic(plan.scope(), "routed Linux attachment does not match current PF return and ingress proofs")
	trace, forward, reverse, ok := attachmentPath(tenant, plan, a)
	if !ok {
		return nil, failure
	}
	byNode := make(map[string]OPNsenseStagedPlan, len(pf))
	linuxNodes := map[string]bool{}
	for _, provider := range linux {
		linuxNodes[provider.Program.NodeID] = true
	}
	for _, provider := range pf {
		if _, duplicate := byNode[provider.Native.NodeID]; duplicate {
			return nil, failure
		}
		byNode[provider.Native.NodeID] = provider
	}
	route := plan.Program.Routes[a.RouteIndex]
	var references []LinuxPFReturnReference
	seen := map[string]bool{}
	for i := 1; i < len(forward)-1; i++ {
		state, peer := forward[i], forward[i+1]
		provider, found := byNode[state.NodeID]
		if !found && linuxNodes[state.NodeID] && !seen[state.NodeID] {
			seen[state.NodeID] = true
			continue // Its exact two-direction proof is checked separately.
		}
		if !found || seen[state.NodeID] {
			return nil, failure
		}
		seen[state.NodeID] = true
		observed, ok := selectedAttachmentHop(a.Witness.ForwardHops, trace.Forward.Selections[i], peer)
		if !ok {
			return nil, failure
		}
		matched := false
		for j, path := range provider.ReturnPaths {
			if j >= len(provider.Native.Routes) || provider.Native.Routes[j].RuleID != route.RuleID ||
				path.ReplySource != route.Destination || path.Route.Destination != route.Source || !sameAttachmentState(path.State, state) ||
				!sameAttachmentState(path.Peer, peer) || path.Selection.OutgoingInterfaceID != observed.Selection.OutgoingInterfaceID ||
				path.Route.Prefix != observed.SelectedPrefix || path.Route.Gateway != observed.Gateway {
				continue
			}
			if path.Route.Gateway.IsValid() && path.Route.GatewayPrefix != observed.ConnectedPrefix ||
				!path.Route.Gateway.IsValid() && observed.ConnectedPrefix != observed.SelectedPrefix {
				continue
			}
			digest, err := pfReturnProofDigest(path)
			if err != nil {
				return nil, err
			}
			references = append(references, LinuxPFReturnReference{provider.Native.scope(), path.RuleUUID, digest})
			matched = true
		}
		if !matched {
			return nil, failure
		}
	}
	if len(seen) == 0 || len(reverse)-2 != len(seen) {
		return nil, failure
	}
	reverseSeen := map[string]bool{}
	for i := 1; i < len(reverse)-1; i++ {
		state, peer := reverse[i], reverse[i+1]
		provider, found := byNode[state.NodeID]
		if !found && linuxNodes[state.NodeID] && seen[state.NodeID] && !reverseSeen[state.NodeID] {
			reverseSeen[state.NodeID] = true
			continue
		}
		if !found || !seen[state.NodeID] || reverseSeen[state.NodeID] {
			return nil, failure
		}
		reverseSeen[state.NodeID] = true
		observed, ok := selectedAttachmentHop(a.Witness.ReturnHops, trace.Return.Selections[i], peer)
		if !ok {
			return nil, failure
		}
		matched := false
		for _, planned := range provider.Native.Routes {
			if planned.RuleID != route.RuleID {
				continue
			}
			for _, candidate := range planned.Candidates {
				rule := candidate.Evidence.Rule
				if rule.Source != route.Source || rule.Destination != route.Destination || state.IngressInterfaceID != rule.Device ||
					state.RoutingContextID != opnsenseRoutingContext || observed.Selection.OutgoingInterfaceID != rule.TargetGateway.Device ||
					observed.Gateway != rule.TargetGateway.NextHop {
					continue
				}
				if !slices.ContainsFunc(references, func(reference LinuxPFReturnReference) bool {
					return reference.Provider == provider.Native.scope() && reference.RuleUUID == rule.UUID
				}) {
					continue
				}
				if matched {
					return nil, mixedPathDiagnostic(plan.scope(), "routed Linux attachment matches multiple PF ingress gateway candidates")
				}
				matched = true
			}
		}
		if !matched {
			return nil, failure
		}
	}
	slices.SortFunc(references, comparePFReturnReference)
	for i := 1; i < len(references); i++ {
		if comparePFReturnReference(references[i-1], references[i]) >= 0 {
			return nil, failure
		}
	}
	return references, nil
}

func validMixedReturnAttachments(tenant string, release mixedRouteCompilationV2) bool {
	for _, plan := range release.Linux {
		for _, attachment := range plan.ReturnAttachments {
			expected, err := attachmentPFReferences(tenant, plan, attachment, release.OPNsense, release.Linux)
			if err != nil || !slices.Equal(expected, attachment.Peers) {
				return false
			}
			linux, err := attachmentLinuxReferences(tenant, plan, attachment, release.Linux, release.OPNsense)
			if err != nil || !slices.Equal(linux, attachment.LinuxPeers) {
				return false
			}
		}
	}
	return validLinuxAttachmentConsumers(release)
}

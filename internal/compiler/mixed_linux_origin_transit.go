package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"switchyard/internal/domain"
)

// A Linux attachment provider prepares its exact unmarked reply lookup and
// protects the matching original flow before the downstream ingress activates.
// The original flow still uses the provider's compiled classification and RPDB.
func attachmentLinuxProofs(tenant string, consumer LinuxStagedPlan, attachment LinuxReturnAttachment,
	linux []LinuxStagedPlan, pf []OPNsenseStagedPlan, contexts map[RouteScope]string,
) (map[RouteScope]domain.LinuxTransitReturnPath, error) {
	failure := mixedPathDiagnostic(consumer.scope(), "routed Linux attachment does not match current Linux return and ingress proofs")
	trace, forward, reverse, ok := attachmentPath(tenant, consumer, attachment)
	if !ok {
		return nil, failure
	}
	byNode := make(map[string]LinuxStagedPlan, len(linux))
	ambiguous := make(map[string]bool)
	for _, provider := range linux {
		if _, duplicate := byNode[provider.Program.NodeID]; duplicate {
			ambiguous[provider.Program.NodeID] = true
		}
		byNode[provider.Program.NodeID] = provider
	}
	pfNodes := make(map[string]bool, len(pf))
	for _, provider := range pf {
		if _, duplicate := byNode[provider.Native.NodeID]; duplicate {
			ambiguous[provider.Native.NodeID] = true
		}
		pfNodes[provider.Native.NodeID] = true
	}
	result := make(map[RouteScope]domain.LinuxTransitReturnPath)
	route := consumer.Program.Routes[attachment.RouteIndex]
	for i := 1; i < len(forward)-1; i++ {
		state, peer := forward[i], forward[i+1]
		if ambiguous[state.NodeID] {
			return nil, failure
		}
		if pfNodes[state.NodeID] {
			continue
		}
		provider, found := byNode[state.NodeID]
		if !found || provider.Return == nil || contexts[provider.scope()] == "" {
			return nil, failure
		}
		if _, duplicate := result[provider.scope()]; duplicate {
			return nil, failure
		}
		hop, ok := selectedAttachmentHop(attachment.Witness.ForwardHops, trace.Forward.Selections[i], peer)
		if !ok {
			return nil, failure
		}
		back := slices.IndexFunc(reverse, func(s domain.ForwardingState) bool { return s.NodeID == state.NodeID })
		if back <= 0 || back+1 >= len(reverse) {
			return nil, failure
		}
		original, ok := selectedAttachmentHop(attachment.Witness.ReturnHops, trace.Return.Selections[back], reverse[back+1])
		if !ok {
			return nil, failure
		}
		packet := slices.IndexFunc(attachment.Witness.PacketContexts, func(packet domain.PathPacketContext) bool {
			return packet.ID == state.PacketContextID && packet.Source == route.Destination && packet.Destination == route.Source
		})
		if packet < 0 {
			return nil, failure
		}
		proof := domain.LinuxTransitReturnPath{Consumer: domain.NodeRecoveryScope{TenantID: tenant, NodeID: consumer.Program.NodeID,
			NamespaceID: consumer.Program.NamespaceID}, ConsumerPlatform: "linux", ConsumerRouteIndex: attachment.RouteIndex,
			Snapshot: trace.Forward.Snapshot, State: state, Selection: hop.Selection, Peer: peer,
			Packet: attachment.Witness.PacketContexts[packet], Prefix: hop.SelectedPrefix, Gateway: hop.Gateway, ConnectedPrefix: hop.ConnectedPrefix}
		matched := false
		for j, candidate := range provider.Program.Routes {
			if candidate.Source != route.Source || candidate.LastSource() != route.Source || candidate.Destination != route.Destination ||
				candidate.LastDestination() != route.Destination || candidate.RuleID != route.RuleID || candidate.MaxPacketBytes < route.MaxPacketBytes ||
				!sameRoutedTransport(candidate.Transport, route.Transport) || candidate.WireGuard != nil || candidate.Ingress != reverse[back].IngressInterfaceID ||
				candidate.Egress != original.Selection.OutgoingInterfaceID || candidate.Gateway != original.Gateway || j >= len(provider.Paths) {
				continue
			}
			path := provider.Paths[j].Forward
			if path.Snapshot != trace.Return.Snapshot || !attachmentOriginalPrefix(path, reverse[back:], trace.Return.Selections[back:]) {
				continue
			}
			proof.ProviderRouteIndex = uint32(j)
			if !proof.Valid(provider.Program.NodeID, contexts[provider.scope()]) || !validLinuxAttachmentTransit(provider, proof) {
				continue
			}
			if matched {
				return nil, failure
			}
			matched = true
			result[provider.scope()] = proof
		}
		if !matched {
			return nil, failure
		}
	}
	return result, nil
}

func sameRoutedTransport(a, b *domain.LinuxRoutedTransport) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

func attachmentOriginalPrefix(path domain.DirectionalPathTrace, states []domain.ForwardingState, selections []domain.ForwardingSelection) bool {
	if len(path.StateIDs) < len(states) || len(path.Selections) < len(selections) {
		return false
	}
	for i, state := range states {
		if path.StateIDs[i] != state.ID {
			return false
		}
	}
	return slices.Equal(path.Selections[:len(selections)], selections)
}

func validLinuxAttachmentTransit(provider LinuxStagedPlan, proof domain.LinuxTransitReturnPath) bool {
	i := uint64(proof.ProviderRouteIndex)
	if provider.Return == nil || proof.ConsumerPlatform != "linux" || i >= uint64(len(provider.Program.Routes)) || i >= uint64(len(provider.Return.Prefixes)) {
		return false
	}
	route := provider.Program.Routes[i]
	if route.Source != route.LastSource() || route.Destination != route.LastDestination() || proof.Packet.Source != route.Destination ||
		proof.Packet.Destination != route.Source || proof.Packet.Length < route.MaxPacketBytes || proof.State.IngressInterfaceID != route.Egress ||
		proof.Selection.OutgoingInterfaceID != route.Ingress || proof.Prefix != provider.Return.Prefixes[i] {
		return false
	}
	gateway, via := provider.Return.GatewayForRoute(int(i))
	if via {
		return proof.Gateway == gateway.Gateway && proof.ConnectedPrefix == gateway.GatewayPrefix
	}
	return !proof.Gateway.IsValid() && proof.ConnectedPrefix == proof.Prefix
}

func linuxAttachmentProofDigest(proof domain.LinuxTransitReturnPath) (string, error) {
	raw, err := json.Marshal(proof)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func linuxAttachmentReferences(proofs map[RouteScope]domain.LinuxTransitReturnPath) ([]LinuxReturnReference, error) {
	var references []LinuxReturnReference
	for provider, proof := range proofs {
		digest, err := linuxAttachmentProofDigest(proof)
		if err != nil {
			return nil, err
		}
		references = append(references, LinuxReturnReference{Provider: provider, ProofDigest: digest})
	}
	slices.SortFunc(references, func(a, b LinuxReturnReference) int { return compareHostScopes(a.Provider, b.Provider) })
	return references, nil
}

func bindAttachmentLinuxReferences(tenant string, consumer LinuxStagedPlan, attachment LinuxReturnAttachment,
	linux []LinuxStagedPlan, pf []OPNsenseStagedPlan, capabilities map[compileNodeScope]hostNodeCapability,
) ([]LinuxReturnReference, error) {
	contexts := make(map[RouteScope]string, len(linux))
	for _, provider := range linux {
		capability := capabilities[compileNodeScope{provider.Program.NodeID, provider.Program.NamespaceID}].Return
		if capability != nil {
			contexts[provider.scope()] = capability.TransitContext
		}
	}
	proofs, err := attachmentLinuxProofs(tenant, consumer, attachment, linux, pf, contexts)
	if err != nil {
		return nil, err
	}
	for i := range linux {
		provider := &linux[i]
		proof, exists := proofs[provider.scope()]
		if !exists {
			continue
		}
		original, found := originalAttachmentState(attachment, provider.Program.NodeID)
		route := provider.Program.Routes[proof.ProviderRouteIndex]
		capability := capabilities[compileNodeScope{provider.Program.NodeID, provider.Program.NamespaceID}]
		if !found || !slices.ContainsFunc(capability.Egresses, func(egress hostEgressCapability) bool {
			return egress.ID == route.EgressID && egress.LeaseID == route.EgressLeaseID && egress.RoutingContextID == original.RoutingContextID
		}) {
			return nil, mixedPathDiagnostic(consumer.scope(), "Linux attachment ingress uses a different native routing context")
		}
		for _, prior := range provider.Return.Transit {
			if prior.OrderKey() == proof.OrderKey() {
				return nil, mixedPathDiagnostic(consumer.scope(), "duplicate Linux return attachment proof")
			}
		}
		if len(provider.Return.Transit) >= maxHostRoutePairs {
			return nil, mixedPathDiagnostic(provider.scope(), "Linux transit return observations exceed the scope bound")
		}
		provider.Return.TransitContext = contexts[provider.scope()]
		provider.Return.Transit = append(provider.Return.Transit, proof)
		slices.SortFunc(provider.Return.Transit, func(a, b domain.LinuxTransitReturnPath) int { return strings.Compare(a.OrderKey(), b.OrderKey()) })
	}
	return linuxAttachmentReferences(proofs)
}

func originalAttachmentState(attachment LinuxReturnAttachment, node string) (domain.ForwardingState, bool) {
	var found domain.ForwardingState
	for _, state := range attachment.Witness.Trace.Return.States {
		if state.NodeID != node {
			continue
		}
		if found.ID != "" {
			return domain.ForwardingState{}, false
		}
		found = state
	}
	return found, found.ID != ""
}

func attachmentLinuxReferences(tenant string, consumer LinuxStagedPlan, attachment LinuxReturnAttachment,
	linux []LinuxStagedPlan, pf []OPNsenseStagedPlan,
) ([]LinuxReturnReference, error) {
	contexts := make(map[RouteScope]string, len(linux))
	for _, provider := range linux {
		if provider.Return != nil {
			contexts[provider.scope()] = provider.Return.TransitContext
		}
	}
	proofs, err := attachmentLinuxProofs(tenant, consumer, attachment, linux, pf, contexts)
	if err != nil {
		return nil, err
	}
	for _, provider := range linux {
		proof, found := proofs[provider.scope()]
		if found && (provider.Return == nil || !slices.Contains(provider.Return.Transit, proof)) {
			return nil, ErrInvalidPlan
		}
	}
	return linuxAttachmentReferences(proofs)
}

func validLinuxAttachmentConsumers(release mixedRouteCompilationV2) bool {
	for _, provider := range release.Linux {
		if provider.Return == nil {
			continue
		}
		for _, proof := range provider.Return.Transit {
			if proof.ConsumerPlatform != "linux" {
				continue
			}
			digest, err := linuxAttachmentProofDigest(proof)
			if err != nil {
				return false
			}
			found := false
			for _, consumer := range release.Linux {
				if consumer.scope() != (RouteScope{proof.Consumer.NodeID, proof.Consumer.NamespaceID}) {
					continue
				}
				for _, attachment := range consumer.ReturnAttachments {
					if attachment.RouteIndex == proof.ConsumerRouteIndex && slices.Contains(attachment.LinuxPeers, LinuxReturnReference{provider.scope(), digest}) {
						found = true
					}
				}
			}
			if !found {
				return false
			}
		}
	}
	return true
}

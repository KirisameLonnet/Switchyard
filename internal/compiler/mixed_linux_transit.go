package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"

	"switchyard/internal/domain"
)

type linuxTransitReturns map[RouteScope]map[string]domain.LinuxTransitReturnPath

func (results linuxTransitReturns) collectPF(consumer RouteScope, witness domain.PathWitnessInput, trace domain.DirectionalPathTrace,
	rule domain.OPNsenseFilterRule, managed map[string][]RouteScope, linux map[compileNodeScope]hostNodeCapability,
) error {
	states, start, err := orderedPathStates(consumer, witness.Trace.Return, trace)
	if err != nil {
		return err
	}
	for i := start + 1; i < len(states); i++ {
		state := states[i]
		scopes := managed[state.NodeID]
		if len(scopes) != 1 {
			continue // The graph rejects ambiguous managed namespaces.
		}
		scope := scopes[0]
		capability := linux[compileNodeScope{scope.NodeID, scope.NamespaceID}].Return
		if capability == nil {
			continue // Preserve the old artifact without native authorization.
		}
		if capability.TransitContext == "" {
			return mixedPathDiagnostic(scope, "staged Linux return capability does not cover transit for another managed scope")
		}
		if i+1 >= len(states) || i >= len(trace.Selections) {
			return mixedPathDiagnostic(scope, "transit requires a selected Linux outgoing return hop")
		}
		hop := trace.Selections[i]
		peer := states[i+1]
		step, ok := witnessedLinuxTransit(scope, consumer, rule, trace.Snapshot, witness, state, hop, peer, capability.TransitContext)
		if !ok {
			return mixedPathDiagnostic(scope, "the selected Linux return hop does not prove the scoped native IP route")
		}
		if results[scope] == nil {
			results[scope] = make(map[string]domain.LinuxTransitReturnPath)
		}
		key := step.OrderKey()
		if prior, exists := results[scope][key]; exists {
			if prior != step {
				return mixedPathDiagnostic(scope, "Linux transit return observations disagree")
			}
			continue
		}
		if len(results[scope]) >= maxHostRoutePairs {
			return mixedPathDiagnostic(scope, "Linux transit return observations exceed the scope bound")
		}
		results[scope][key] = step
	}
	return nil
}

func witnessedLinuxTransit(scope, consumer RouteScope, rule domain.OPNsenseFilterRule, snapshot domain.PathSnapshotRef,
	witness domain.PathWitnessInput, state domain.ForwardingState, edge domain.ForwardingSelection, peer domain.ForwardingState, contextID string,
) (domain.LinuxTransitReturnPath, bool) {
	packet := slices.IndexFunc(witness.PacketContexts, func(packet domain.PathPacketContext) bool {
		return packet.ID == state.PacketContextID && packet.Source == rule.Destination && packet.Destination == rule.Source
	})
	hop := slices.IndexFunc(witness.ReturnHops, func(hop domain.PathHopObservation) bool {
		return hop.Selection == edge && hop.ReceivingInterfaceID == peer.IngressInterfaceID &&
			hop.Link == domain.PathLinkIP && hop.NATLeaseID == ""
	})
	if packet < 0 || hop < 0 {
		return domain.LinuxTransitReturnPath{}, false
	}
	native := witness.ReturnHops[hop]
	proof := domain.LinuxTransitReturnPath{Consumer: domain.NodeRecoveryScope{TenantID: witness.Trace.TenantID,
		NodeID: consumer.NodeID, NamespaceID: consumer.NamespaceID}, RuleUUID: rule.UUID, Snapshot: snapshot,
		State: state, Selection: edge, Peer: peer, Packet: witness.PacketContexts[packet], Prefix: native.SelectedPrefix,
		Gateway: native.Gateway, ConnectedPrefix: native.ConnectedPrefix}
	return proof, proof.Valid(scope.NodeID, contextID)
}

func (results linuxTransitReturns) scoped(scope RouteScope) []domain.LinuxTransitReturnPath {
	var out []domain.LinuxTransitReturnPath
	for _, value := range results[scope] {
		out = append(out, value)
	}
	slices.SortFunc(out, func(a, b domain.LinuxTransitReturnPath) int { return strings.Compare(a.OrderKey(), b.OrderKey()) })
	return out
}

func consistentTransitLookups(paths []domain.LinuxTransitReturnPath) bool {
	type request struct {
		source, destination netip.Addr
		ingress             string
	}
	type route struct {
		prefix, onLink netip.Prefix
		gateway        netip.Addr
		egress         string
	}
	seen := make(map[request]route, len(paths))
	for _, p := range paths {
		key := request{p.Packet.Source, p.Packet.Destination, p.State.IngressInterfaceID}
		value := route{p.Prefix, p.ConnectedPrefix, p.Gateway, p.Selection.OutgoingInterfaceID}
		if prior, exists := seen[key]; exists && prior != value {
			return false
		}
		seen[key] = value
	}
	return true
}

// OPNsenseLinuxTransitReturn binds a PF consumer to one exact projected
// Linux observation without disclosing the neighboring native route.
type OPNsenseLinuxTransitReturn struct {
	Provider    RouteScope `json:"provider"`
	RuleUUID    string     `json:"ruleUuid"`
	ProofDigest string     `json:"proofSha256"`
}

func mixedLinuxTransitReferences(plans []LinuxStagedPlan) (map[RouteScope][]OPNsenseLinuxTransitReturn, error) {
	byConsumer := make(map[RouteScope][]OPNsenseLinuxTransitReturn)
	for _, plan := range plans {
		if plan.Return == nil {
			continue
		}
		for _, path := range plan.Return.Transit {
			if path.ConsumerPlatform == "linux" {
				continue
			}
			raw, err := json.Marshal(path)
			if err != nil {
				return nil, ErrInvalidPlan
			}
			sum := sha256.Sum256(raw)
			consumer := RouteScope{path.Consumer.NodeID, path.Consumer.NamespaceID}
			byConsumer[consumer] = append(byConsumer[consumer],
				OPNsenseLinuxTransitReturn{plan.scope(), path.RuleUUID, hex.EncodeToString(sum[:])})
		}
	}
	for _, refs := range byConsumer {
		slices.SortFunc(refs, compareTransitReference)
	}
	return byConsumer, nil
}

func compareTransitReference(a, b OPNsenseLinuxTransitReturn) int {
	if order := compareHostScopes(a.Provider, b.Provider); order != 0 {
		return order
	}
	if order := strings.Compare(a.RuleUUID, b.RuleUUID); order != 0 {
		return order
	}
	return strings.Compare(a.ProofDigest, b.ProofDigest)
}

func (plan OPNsenseStagedPlan) validLinuxTransitReferences(steps []domain.NativePlanStep) bool {
	if len(plan.LinuxTransitReturns) == 0 {
		return true
	}
	consumer := mixedStageID(RoutePlatformOPNsense, mixedStageRef{plan.Native.scope(), domain.PrepareReturn})
	i := slices.IndexFunc(steps, func(step domain.NativePlanStep) bool { return step.ID == consumer })
	if i < 0 {
		return false
	}
	active := make(map[string]bool, len(plan.ReturnPaths))
	for _, local := range plan.ReturnPaths {
		active[local.RuleUUID] = true
	}
	for iRef, reference := range plan.LinuxTransitReturns {
		provider := mixedStageID(RoutePlatformLinux, mixedStageRef{reference.Provider, domain.PrepareReturn})
		if !validPlanID(reference.Provider.NodeID) || !validPlanID(reference.Provider.NamespaceID) ||
			!active[reference.RuleUUID] || !validPathDigest(reference.ProofDigest) || !slices.Contains(steps[i].Prerequisites, provider) ||
			iRef > 0 && compareTransitReference(plan.LinuxTransitReturns[iRef-1], reference) >= 0 {
			return false
		}
	}
	return true
}

func validMixedLinuxTransitWitnesses(artifact mixedRouteCompilationV2) bool {
	references, err := mixedLinuxTransitReferences(artifact.Linux)
	if err != nil {
		return false
	}
	byScope := make(map[RouteScope]OPNsenseStagedPlan, len(artifact.OPNsense))
	for _, plan := range artifact.OPNsense {
		scope := plan.Native.scope()
		if !plan.validLinuxTransitReferences(artifact.Steps) || !slices.Equal(references[scope], plan.LinuxTransitReturns) {
			return false
		}
		byScope[scope] = plan
	}
	for _, plan := range artifact.Linux {
		if plan.Return == nil {
			continue
		}
		for _, path := range plan.Return.Transit {
			if path.ConsumerPlatform == "linux" {
				continue // Linux attachments are checked with their full witnesses.
			}
			consumer, found := byScope[RouteScope{path.Consumer.NodeID, path.Consumer.NamespaceID}]
			if !found || !linuxTransitMatchesConsumer(path, consumer) {
				return false
			}
		}
	}
	return true
}

func linuxTransitMatchesConsumer(path domain.LinuxTransitReturnPath, consumer OPNsenseStagedPlan) bool {
	for i, route := range consumer.Native.Routes {
		for _, candidate := range route.Candidates {
			rule := candidate.Evidence.Rule
			if rule.UUID != path.RuleUUID || path.Packet.Source != rule.Destination || path.Packet.Destination != rule.Source {
				continue
			}
			trace := candidate.Path.Return
			linux := slices.Index(trace.Selections, path.Selection)
			pf := slices.Index(trace.Selections, consumer.ReturnPaths[i].Selection)
			if trace.Snapshot == path.Snapshot && pf >= 0 && linux > pf &&
				linux+1 < len(trace.StateIDs) && trace.StateIDs[linux] == path.State.ID && trace.StateIDs[linux+1] == path.Peer.ID {
				return true
			}
		}
	}
	return false
}

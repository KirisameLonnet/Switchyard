package compiler

import (
	"slices"

	"switchyard/internal/domain"
)

func meshOriginOPNsenseObservations(tenant string, inputs []MeshRouteInput, pins []MeshPathPin) (opnsenseObservations, error) {
	out := opnsenseObservations{ingresses: map[compileNodeScope][]domain.LinuxForwardBlock{},
		rules: map[compileNodeScope]map[opnsenseSelector]opnsenseRuleBinding{}, paths: map[opnsensePathKey]opnsenseObservedPath{}}
	nodes := map[compileNodeScope]opnsenseNodeCapability{}
	for i, pin := range pins {
		if !pin.PFOrigin.Valid() {
			continue
		}
		origin := pin.Forward[0]
		facts := pin.PFOrigin
		native := facts.Rule.Rule
		scope := compileNodeScope{origin.NodeID, origin.NamespaceID}
		plan, err := rederiveMeshPath(inputs[i])
		if err != nil || plan.ForwardOrigin.OPNsense != facts {
			return opnsenseObservations{}, mixedPathDiagnostic(origin, "the original PF rule and local reply changed")
		}
		witness := nativeMeshWitness(plan.Witness, pin)
		regions := func(direction domain.DirectionalPathInput, class PacketClass) []PathSelectionRegion {
			rows := make([]PathSelectionRegion, len(direction.Selections))
			for i, edge := range direction.Selections {
				rows[i] = PathSelectionRegion{Packets: class, Selection: edge}
			}
			return rows
		}
		first, ok := startPathState(witness.Trace.Forward)
		packet := slices.IndexFunc(witness.PacketContexts, func(p domain.PathPacketContext) bool { return p.ID == first.PacketContextID })
		key := opnsensePathKey{scope, pin.SubjectID, pin.EgressID, pin.Source, pin.Destination}
		if _, duplicate := out.paths[key]; duplicate || !ok || packet < 0 ||
			!forwardPathUsesPFRule(witness, origin.NodeID, native) {
			return opnsenseObservations{}, mixedPathDiagnostic(origin, "the selected PF route is ambiguous or lacks its native rule")
		}
		out.paths[key] = opnsenseObservedPath{witness: hostPathWitness{SubjectID: pin.SubjectID, EgressID: pin.EgressID,
			NamespaceID: scope.namespace, Path: witness, Regions: &PathClassObservations{
				Forward: regions(witness.Trace.Forward, inputs[i].Request.Class), Return: regions(witness.Trace.Return, reverseClass(inputs[i].Request.Class))}},
			packet: witness.PacketContexts[packet], meshOrigin: &facts}
		entry := domain.LinuxForwardBlock{SubjectID: pin.SubjectID, Interface: native.Device, Source: witness.IngressSourceRange}
		if !slices.Contains(out.ingresses[scope], entry) {
			out.ingresses[scope] = append(out.ingresses[scope], entry)
		}
		node := nodes[scope]
		node.NodeID, node.NamespaceID, node.OwnerTenant = origin.NodeID, origin.NamespaceID, tenant
		node.Rules = append(node.Rules, opnsenseRuleBinding{SubjectID: pin.SubjectID,
			Candidates: []opnsenseGatewayCandidate{{EgressID: pin.EgressID, Evidence: facts.Rule}}})
		nodes[scope] = node
	}
	for scope, node := range nodes {
		bindings, err := indexOPNsenseRules(node, out.ingresses[scope])
		if err != nil {
			return opnsenseObservations{}, err
		}
		out.rules[scope] = bindings
	}
	return out, nil
}

func (o opnsenseObservations) meshReturn(scope RouteScope, witness domain.PathWitnessInput, trace domain.DirectionalPathTrace,
	rule domain.OPNsenseFilterRule,
) (OPNsenseReturnPath, bool, error) {
	var facts *domain.InventoryOPNsensePath
	for key, path := range o.paths {
		if key.scope == (compileNodeScope{scope.NodeID, scope.NamespaceID}) && path.meshOrigin != nil && path.meshOrigin.Rule.Rule == rule {
			if facts != nil && *facts != *path.meshOrigin {
				return OPNsenseReturnPath{}, false, ErrUnverifiedPath
			}
			facts = path.meshOrigin
		}
	}
	if facts == nil {
		return OPNsenseReturnPath{}, false, nil
	}
	states, local, err := orderedPathStates(scope, witness.Trace.Return, trace)
	if err != nil || local != len(states)-1 || states[local].RoutingContextID != opnsenseRoutingContext ||
		states[local].IngressInterfaceID != rule.TargetGateway.Device {
		return OPNsenseReturnPath{}, false, mixedPathDiagnostic(scope, "the mesh reply does not reach its original PF ingress")
	}
	return OPNsenseReturnPath{RuleUUID: rule.UUID, ReplySource: rule.Destination, Snapshot: trace.Snapshot,
		State: states[local], Route: facts.Return, MeshOrigin: facts}, true, nil
}

func validStagedMeshPFOrigins(pins []MeshPathPin, plans []OPNsenseStagedPlan) bool {
	remaining := 0
	for _, pin := range pins {
		if !pin.PFOrigin.Valid() {
			continue
		}
		found := false
		for _, plan := range plans {
			if plan.Native.scope() != pin.Forward[0] {
				continue
			}
			for i, path := range plan.ReturnPaths {
				route := plan.Native.Routes[i]
				if path.MeshOrigin != nil && *path.MeshOrigin == pin.PFOrigin && route.SubjectID == pin.SubjectID &&
					len(route.Candidates) == 1 && route.Candidates[0].EgressID == pin.EgressID {
					forward, reply := route.Candidates[0].Path.Forward, route.Candidates[0].Path.Return
					found = forward.Snapshot == pin.Evidence[0] && reply.Snapshot == pin.Evidence[0] &&
						meshStepIdentitiesMatch(forward.Selections, pin.Choice.Forward, pin.ForwardNative) &&
						meshStepIdentitiesMatch(reply.Selections, pin.Choice.Return, pin.ReturnNative)
				}
			}
		}
		if !found {
			return false
		}
		remaining++
	}
	for _, plan := range plans {
		for _, path := range plan.ReturnPaths {
			if path.MeshOrigin != nil {
				remaining--
			}
		}
	}
	return remaining == 0
}

func meshStepIdentitiesMatch(native, observed []domain.ForwardingSelection, hops []meshNativeHop) bool {
	if len(native) != len(observed) || len(native)+1 != len(hops) {
		return false
	}
	for i, step := range native {
		want := observed[i]
		want.OutgoingInterfaceID = hops[i].Egress
		if step != want {
			return false
		}
	}
	return true
}

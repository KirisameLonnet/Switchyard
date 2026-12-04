package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"
	"strings"

	"switchyard/internal/domain"
)

const (
	MixedRouteReleaseCompilerV2    = "switchyard.mixed-route.release.v2"
	MixedRoutePlanSchemaV2         = "switchyard.mixed-route-plan.v2"
	MixedRouteInventorySchemaV2    = "switchyard.compile-mixed-inventory.v2"
	MixedRouteCapabilitiesSchemaV2 = "switchyard.compile-mixed-capabilities.v2"
)

type mixedRouteCompilationV2 struct {
	SchemaVersion string                      `json:"schemaVersion"`
	Inputs        domain.SnapshotManifest     `json:"inputs"`
	IR            mixedRouteIR                `json:"ir"`
	Linux         []LinuxStagedPlan           `json:"linux"`
	OPNsense      []OPNsenseStagedPlan        `json:"opnsense"`
	OpenWrt       []OpenWrtPolicyCapabilities `json:"openWrt,omitempty"`
	Steps         []domain.NativePlanStep     `json:"steps"`
	PlanHash      string                      `json:"planHash"`
}

type OPNsenseStagedPlan struct {
	Native              OPNsenseNativePlan                     `json:"native"`
	ReturnPaths         []OPNsenseReturnPath                   `json:"returnPaths"`
	LinuxTransitReturns []OPNsenseLinuxTransitReturn           `json:"linuxTransitReturns,omitempty"`
	PreparedPaths       []domain.InventoryOPNsensePreparedPath `json:"preparedPaths,omitempty"`
}

type OPNsenseReturnPath struct {
	RuleUUID    string                        `json:"ruleUuid"`
	ReplySource netip.Addr                    `json:"replySource"`
	Snapshot    domain.PathSnapshotRef        `json:"snapshot"`
	State       domain.ForwardingState        `json:"state"`
	Selection   domain.ForwardingSelection    `json:"selection"`
	Peer        domain.ForwardingState        `json:"peer"`
	Route       domain.OPNsenseReturnRoute    `json:"route"`
	MeshOrigin  *domain.InventoryOPNsensePath `json:"meshOrigin,omitempty"`
}

type mixedStageRef struct {
	scope RouteScope
	stage domain.NativeStage
}

type mixedStageGraph map[mixedStageRef]map[mixedStageRef]bool

var mixedActivationStages = [...]domain.NativeStage{domain.PrepareEgress, domain.PrepareReturn, domain.ProtectIngress, domain.ActivateIngress}

func compileMixedRoutesV2(tenant string, manifest domain.SnapshotManifest, byKind map[domain.SnapshotKind]domain.Snapshot,
	analysis domain.IntentAnalysis,
) (mixedRouteCompilationV2, error) {
	var empty mixedRouteCompilationV2
	resolved := analysis.Resolved
	host, pf, pins, err := readStagedObservations(tenant, manifest.CompilerVersion, byKind)
	if err != nil {
		return empty, err
	}
	managed := make(map[string][]RouteScope)
	for scope := range host.leases {
		managed[scope.node] = append(managed[scope.node], RouteScope{scope.node, scope.namespace})
	}
	pfScopes := make([]RouteScope, 0, len(pf.rules))
	for scope := range pf.rules {
		if len(managed[scope.node]) != 0 {
			return empty, mixedPathDiagnostic(RouteScope{scope.node, scope.namespace}, "the PF origin is registered for another native platform")
		}
		local := RouteScope{scope.node, scope.namespace}
		pfScopes = append(pfScopes, local)
		managed[scope.node] = []RouteScope{local}
	}
	slices.SortFunc(pfScopes, compareHostScopes)
	graph := make(mixedStageGraph)
	transit := make(linuxTransitReturns)
	localWitnesses := make(map[RouteScope][]domain.PathWitnessInput)
	schema := MixedRoutePlanSchemaV2
	if manifest.CompilerVersion == MixedRouteReleaseCompilerV3 {
		schema = MixedRoutePlanSchemaV3
	}
	result := mixedRouteCompilationV2{SchemaVersion: schema, Inputs: manifest, IR: mixedRouteIR{Policy: resolved, LinuxPlanSchema: host.planSchema, Mesh: pins}}
	if schema == MixedRoutePlanSchemaV3 {
		capabilities, err := decodeMixedMeshCapabilities(byKind[domain.SnapshotCapabilities])
		if err != nil {
			return empty, err
		}
		result.IR.MeshRetirement = capabilities.RetireRevision
		result.Linux, err = lowerRetiringLinux(capabilities.RetiringLinux)
		if err != nil {
			return empty, err
		}
		result.OPNsense, err = stagedPFPreparations(tenant, capabilities.PreparedPF, pins)
		if err != nil {
			return empty, err
		}
		for _, plan := range result.OPNsense {
			scope := plan.Native.scope()
			if len(managed[scope.NodeID]) != 0 || !validStagedPreparedPFPolicy(tenant, resolved.Policy, analysis.DNSConditions, pins, plan) {
				return empty, mixedPathDiagnostic(scope, "the prepared PF program does not match the policy at this origin")
			}
			if dns := plan.Native.Policy.Program.DNS; dns != nil {
				if err := checkOPNsenseDNSAliasExpiry(plan.Native.Policy.Program.Model); err != nil {
					return empty, err
				}
				result.IR.PFDNSConditions = append(result.IR.PFDNSConditions, dns.Conditions...)
			}
			managed[scope.NodeID] = []RouteScope{scope}
		}
		result.OpenWrt, err = readStagedOpenWrtPolicies(tenant, byKind[domain.SnapshotCapabilities], resolved.Policy, pins)
		if err != nil {
			return empty, err
		}
		for _, plan := range result.OpenWrt {
			scope := plan.scope()
			if len(managed[scope.NodeID]) != 0 {
				return empty, mixedPathDiagnostic(scope, "the node is already prepared for another native platform")
			}
			managed[scope.NodeID] = []RouteScope{scope}
		}
	}
	var linux []LinuxHostNativePlan
	if result.IR.MeshRetirement == 0 && (len(host.ingresses) != 0 || !result.nativeOnlyMesh()) {
		linux, err = lowerHostPlansWithWitnesses(host, resolved.Policy, nil,
			func(scope compileNodeScope, witness domain.PathWitnessInput, trace domain.PathTraceResult) error {
				local := RouteScope{scope.node, scope.namespace}
				localWitnesses[local] = append(localWitnesses[local], witness)
				return graph.addPath(RouteScope{scope.node, scope.namespace}, managed, witness, trace)
			})
		if err != nil {
			return empty, err
		}
	}
	if len(linux)+len(result.Linux) == 0 && !result.nativeOnlyMesh() || schema == MixedRoutePlanSchemaV2 && len(pfScopes) == 0 ||
		schema == MixedRoutePlanSchemaV3 && len(pins) == 0 && result.IR.MeshRetirement == 0 ||
		len(linux)+len(result.Linux)+len(pfScopes)+len(result.OPNsense)+len(result.OpenWrt) > maxPlanSteps/len(mixedActivationStages) {
		return empty, ErrInvalidPlan
	}
	classes := 0
	for _, scope := range pfScopes {
		var plan OPNsenseStagedPlan
		byRule := make(map[string]OPNsenseReturnPath)
		plan.Native, err = pf.lower(compileNodeScope{scope.NodeID, scope.NamespaceID}, resolved.Policy, &classes,
			func(witness domain.PathWitnessInput, trace domain.PathTraceResult, rule domain.OPNsenseFilterRule) error {
				if err := graph.addPath(scope, managed, witness, trace); err != nil {
					return err
				}
				if err := transit.collectPF(scope, witness, trace.Return, rule, managed, host.leases); err != nil {
					return err
				}
				proof, mesh, err := pf.meshReturn(scope, witness, trace.Return, rule)
				if err == nil && !mesh {
					proof, err = exactOPNsenseReturnPath(scope, witness, trace.Return, rule)
				}
				if err != nil {
					return err
				}
				if previous, exists := byRule[rule.UUID]; exists && previous != proof {
					return mixedPathDiagnostic(scope, "gateway candidates have different exact PF return paths")
				}
				byRule[rule.UUID] = proof
				return nil
			})
		if err != nil {
			return empty, err
		}
		for _, route := range plan.Native.Routes {
			plan.ReturnPaths = append(plan.ReturnPaths, byRule[route.Candidates[0].Evidence.Rule.UUID])
		}
		result.OPNsense = append(result.OPNsense, plan)
	}
	slices.SortFunc(result.OPNsense, func(a, b OPNsenseStagedPlan) int {
		return compareHostScopes(a.Native.scope(), b.Native.scope())
	})
	for _, plan := range linux {
		scope := plan.scope()
		staged := LinuxStagedPlan{LinuxHostNativePlan: plan, MeshReturn: meshReturnPaths(pins, scope), MeshEgress: host.automatic[scope]}
		for i, route := range staged.Program.Routes {
			staged.Program.Routes[i].MeshOwned = slices.Contains(staged.MeshEgress, meshSlotForRoute(route))
		}
		capability := host.leases[compileNodeScope{scope.NodeID, scope.NamespaceID}].Return
		if capability != nil {
			staged.Return, err = capability.lower(plan.Program, transit.scoped(scope))
			if err != nil {
				return empty, err
			}
		}
		result.Linux = append(result.Linux, staged)
	}
	for i := range host.dns {
		dns := &host.dns[i]
		local := RouteScope{NodeID: dns.Scope.Node.NodeID, NamespaceID: dns.Scope.Node.NamespaceID}
		index := slices.IndexFunc(result.Linux, func(plan LinuxStagedPlan) bool { return plan.scope() == local })
		if index < 0 || result.Linux[index].DNS != nil {
			return empty, CompileDiagnostic{Code: "unsupported-capability", Field: "capabilities.linuxDns", NodeID: local.NodeID,
				Details: "each DNS binding requires a distinct Linux stage with proven device routes"}
		}
		result.Linux[index].DNS = dns
		if !result.Linux[index].validDNS(tenant) {
			return empty, CompileDiagnostic{Code: "unsupported-capability", Field: "capabilities.linuxDns", NodeID: local.NodeID,
				Details: "the DNS scope, group, leased table or bounded route is unsupported"}
		}
	}
	for i := range result.Linux {
		plan := &result.Linux[i]
		capability := host.leases[compileNodeScope{plan.scope().NodeID, plan.scope().NamespaceID}].Return
		if err := bindLinuxReturnAttachments(tenant, plan, capability, localWitnesses[plan.scope()], result.OPNsense, graph, result.Linux, host.leases); err != nil {
			return empty, err
		}
	}
	if err := bindMeshPreparedIngress(pins, result.Linux, localWitnesses); err != nil {
		return empty, err
	}
	if schema == MixedRoutePlanSchemaV3 {
		linuxAnalysis := analysis
		linuxAnalysis.DNSConditions = slices.DeleteFunc(slices.Clone(analysis.DNSConditions), func(condition domain.DNSRuleCondition) bool {
			if !slices.ContainsFunc(result.IR.PFDNSConditions, func(bound domain.DNSRuleCondition) bool {
				return reflect.DeepEqual(condition, bound)
			}) {
				return false
			}
			// Transit rules follow the PF selection. A conditional rule
			// used by a separate Linux ingress still needs its own resolver.
			for _, plan := range result.Linux {
				for _, route := range plan.Program.Routes {
					if route.RuleID == condition.RuleID {
						hop, err := meshDNSRouteHop(plan.scope(), route, pins)
						if err != nil || hop == 0 {
							return false
						}
					}
				}
			}
			return true
		})
		if err := bindLinuxMeshDNS(linuxAnalysis, byKind[domain.SnapshotCapabilities], pins, result.Linux); err != nil {
			return empty, err
		}
	}
	if !validMeshStagePrograms(pins, result.Linux, result.OpenWrt) {
		return empty, ErrUnverifiedPath
	}
	if !validStagedMeshPFOrigins(pins, result.OPNsense) {
		return empty, ErrUnverifiedPath
	}
	if err := graph.addMeshOrder(pins, result.Linux, result.OpenWrt); err != nil {
		return empty, err
	}
	if err := graph.addMeshRetirement(result); err != nil {
		return empty, err
	}
	references, err := mixedLinuxTransitReferences(result.Linux)
	if err != nil {
		return empty, err
	}
	for i := range result.OPNsense {
		result.OPNsense[i].LinuxTransitReturns = references[result.OPNsense[i].Native.scope()]
	}
	steps, err := graph.steps(result)
	if err != nil {
		return empty, err
	}
	for _, plan := range result.Linux {
		capability := host.leases[compileNodeScope{plan.scope().NodeID, plan.scope().NamespaceID}].Return
		if !plan.validReturn(tenant, steps) || !plan.validMeshEgress(manifest.CompilerVersion) ||
			plan.Return == nil && len(plan.MeshReturn) == 0 && capability != nil && linuxReturnRequired(plan.scope(), steps) {
			return empty, mixedPathDiagnostic(plan.scope(), "staged Linux return capability does not cover transit for another managed scope")
		}
	}
	ir, err := json.Marshal(result.IR)
	if err != nil {
		return empty, ErrCompile
	}
	identity, err := BindNativePlan(tenant, manifest, ir, steps)
	if err != nil {
		return empty, CompileDiagnostic{Code: "unreachable-path", Field: "dependencies", Details: err.Error()}
	}
	result.PlanHash, result.Steps = identity.Hash, identity.Steps
	return result, nil
}

func (g mixedStageGraph) addPath(local RouteScope, managed map[string][]RouteScope, witness domain.PathWitnessInput, trace domain.PathTraceResult) error {
	if len(witness.NATLeases) != 0 {
		return mixedPathDiagnostic(local, "the staged mixed compiler does not support address translation")
	}
	forward, index, err := orderedPathStates(local, witness.Trace.Forward, trace.Forward)
	if err != nil {
		return err
	}
	reverse, reverseIndex, err := orderedPathStates(local, witness.Trace.Return, trace.Return)
	if err != nil {
		return err
	}
	for _, edges := range []struct {
		states       []domain.ForwardingState
		operation    domain.NativeStage
		prerequisite domain.NativeStage
	}{
		{forward[:index], domain.ActivateIngress, domain.ProtectIngress},
		{forward[index+1:], domain.ActivateIngress, domain.ActivateIngress},
		{reverse[reverseIndex+1:], domain.PrepareReturn, domain.PrepareReturn},
	} {
		for _, state := range edges.states {
			scopes := managed[state.NodeID]
			if len(scopes) > 1 {
				return CompileDiagnostic{Code: "ambiguous-identity", NodeID: state.NodeID, Field: "inventory.witnesses",
					Details: "the selected path crosses a managed node with an ambiguous namespace"}
			}
			if len(scopes) == 1 {
				g.add(mixedStageRef{local, edges.operation}, mixedStageRef{scopes[0], edges.prerequisite})
			}
		}
	}
	return nil
}

func orderedPathStates(local RouteScope, input domain.DirectionalPathInput, selected domain.DirectionalPathTrace) ([]domain.ForwardingState, int, error) {
	states := make(map[string]domain.ForwardingState, len(input.States))
	for _, state := range input.States {
		states[state.ID] = state
	}
	ordered := make([]domain.ForwardingState, 0, len(selected.StateIDs))
	index := -1
	for i, id := range selected.StateIDs {
		state, ok := states[id]
		if !ok {
			return nil, 0, mixedPathDiagnostic(local, "selected forwarding state is missing")
		}
		if state.NodeID == local.NodeID {
			if index >= 0 {
				return nil, 0, mixedPathDiagnostic(local, "selected direction revisits the local managed node")
			}
			index = i
		}
		ordered = append(ordered, state)
	}
	if index < 0 {
		return nil, 0, mixedPathDiagnostic(local, "selected direction does not cross the local managed node")
	}
	return ordered, index, nil
}

func mixedPathDiagnostic(scope RouteScope, detail string) error {
	return CompileDiagnostic{Code: "unreachable-path", NodeID: scope.NodeID, Field: "inventory.witnesses", Details: detail}
}

func exactOPNsenseReturnPath(scope RouteScope, witness domain.PathWitnessInput, selected domain.DirectionalPathTrace,
	rule domain.OPNsenseFilterRule,
) (OPNsenseReturnPath, error) {
	var empty OPNsenseReturnPath
	states, local, err := orderedPathStates(scope, witness.Trace.Return, selected)
	if err != nil {
		return empty, err
	}
	failure := mixedPathDiagnostic(scope, "the selected return hop does not prove the exact PF FIB-0 rule reply")
	if local >= len(selected.Selections) || local+1 >= len(states) {
		return empty, failure
	}
	state, peer := states[local], states[local+1]
	edge := selected.Selections[local]
	if state.RoutingContextID != opnsenseRoutingContext || edge.StateID != state.ID || edge.NextStateID != peer.ID ||
		edge.OutgoingInterfaceID != rule.Device {
		return empty, failure
	}
	packet := slices.IndexFunc(witness.PacketContexts, func(packet domain.PathPacketContext) bool {
		return packet.ID == state.PacketContextID && packet.Source == rule.Destination && packet.Destination == rule.Source
	})
	hop := slices.IndexFunc(witness.ReturnHops, func(hop domain.PathHopObservation) bool {
		return hop.Selection == edge && hop.ReceivingInterfaceID == peer.IngressInterfaceID && hop.Link == domain.PathLinkIP && hop.NATLeaseID == ""
	})
	if packet < 0 || hop < 0 {
		return empty, failure
	}
	observation := witness.ReturnHops[hop]
	route := domain.OPNsenseReturnRoute{SchemaVersion: domain.OPNsenseReturnRouteSchema, Destination: rule.Source,
		Device: rule.Device, Prefix: observation.SelectedPrefix, Gateway: observation.Gateway}
	if route.Gateway.IsValid() {
		route.GatewayPrefix = observation.ConnectedPrefix
	} else if observation.ConnectedPrefix != observation.SelectedPrefix {
		return empty, failure
	}
	if !route.Valid() {
		return empty, failure
	}
	return OPNsenseReturnPath{RuleUUID: rule.UUID, ReplySource: rule.Destination,
		Snapshot: selected.Snapshot, State: state, Selection: edge, Peer: peer, Route: route}, nil
}

func (g mixedStageGraph) add(step, prerequisite mixedStageRef) {
	if g[step] == nil {
		g[step] = make(map[mixedStageRef]bool)
	}
	g[step][prerequisite] = true
}

func (g mixedStageGraph) steps(result mixedRouteCompilationV2) ([]domain.NativePlanStep, error) {
	platforms := make(map[RouteScope]RoutePlatform)
	steps := make([]domain.NativePlanStep, 0, len(mixedActivationStages)*(len(result.Linux)+len(result.OPNsense)+len(result.OpenWrt)))
	for _, plan := range result.Linux {
		platforms[plan.scope()] = RoutePlatformLinux
	}
	for _, plan := range result.OPNsense {
		platforms[plan.Native.scope()] = RoutePlatformOPNsense
	}
	for _, plan := range result.OpenWrt {
		platforms[plan.scope()] = RoutePlatformOpenWrt
	}
	appendSteps := func(scope RouteScope, plan any) error {
		raw, err := json.Marshal(plan)
		if err != nil {
			return ErrCompile
		}
		artifact := sha256.Sum256(raw)
		for _, stage := range mixedActivationStages {
			local := mixedStageRef{scope, stage}
			step := domain.NativePlanStep{ID: mixedStageID(platforms[scope], local), NodeID: scope.NodeID,
				Stage: stage, ArtifactDigest: hex.EncodeToString(artifact[:])}
			if stage == domain.ActivateIngress {
				for _, ready := range mixedActivationStages[:3] {
					step.Prerequisites = append(step.Prerequisites, mixedStageID(platforms[scope], mixedStageRef{scope, ready}))
				}
			}
			for remote := range g[local] {
				if platforms[remote.scope] == "" {
					return CompileDiagnostic{Code: "unsupported-capability", NodeID: remote.scope.NodeID, Field: "dependencies",
						Details: "the selected prerequisite has no native plan"}
				}
				step.Prerequisites = append(step.Prerequisites, mixedStageID(platforms[remote.scope], remote))
			}
			steps = append(steps, step)
		}
		return nil
	}
	for _, plan := range result.Linux {
		if err := appendSteps(plan.scope(), plan); err != nil {
			return nil, err
		}
	}
	for _, plan := range result.OPNsense {
		if err := appendSteps(plan.Native.scope(), plan); err != nil {
			return nil, err
		}
	}
	for _, plan := range result.OpenWrt {
		if err := appendSteps(plan.scope(), plan); err != nil {
			return nil, err
		}
	}
	return steps, nil
}

func mixedStageID(platform RoutePlatform, ref mixedStageRef) string {
	identity := strings.Join([]string{MixedRoutePlanSchemaV2, string(platform), ref.scope.NodeID, ref.scope.NamespaceID, string(ref.stage)}, "\x00")
	sum := sha256.Sum256([]byte(identity))
	return hex.EncodeToString(sum[:])
}

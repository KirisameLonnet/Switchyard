package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"
	"sort"

	"switchyard/internal/domain"
)

const LinuxHostInventorySchema = "switchyard.compile-host-inventory.v1"
const LinuxHostCapabilitiesSchema = "switchyard.compile-host-capabilities.v1"
const LinuxHostPlanSchema = "switchyard.linux-host-plan.v1"
const LinuxTransportInventorySchema = "switchyard.compile-host-inventory.v2"
const LinuxTransportCapabilitiesSchema = "switchyard.compile-host-capabilities.v2"
const LinuxTransportPlanSchema = "switchyard.linux-host-plan.v2"
const LinuxDestinationRangeInventorySchema = "switchyard.compile-host-inventory.v3"
const LinuxDestinationRangeCapabilitiesSchema = "switchyard.compile-host-capabilities.v3"
const LinuxDestinationRangePlanSchema = "switchyard.linux-host-plan.v3"
const LinuxSourceRangeInventorySchema = "switchyard.compile-host-inventory.v4"
const LinuxSourceRangeCapabilitiesSchema = "switchyard.compile-host-capabilities.v4"
const LinuxSourceRangePlanSchema = "switchyard.linux-host-plan.v4"
const LinuxEgressChoiceInventorySchema = "switchyard.compile-host-inventory.v5"
const LinuxEgressChoiceCapabilitiesSchema = "switchyard.compile-host-capabilities.v5"
const LinuxEgressChoicePlanSchema = "switchyard.linux-host-plan.v5"
const LinuxExistingNATInventorySchema = "switchyard.compile-host-inventory.v6"
const LinuxExistingNATCapabilitiesSchema = "switchyard.compile-host-capabilities.v6"
const LinuxExistingNATPlanSchema = "switchyard.linux-host-plan.v6"
const LinuxExistingNATReleaseCompiler = "switchyard.linux-host.release.v6"
const LinuxWireGuardInventorySchema = "switchyard.compile-host-inventory.v7"
const LinuxWireGuardCapabilitiesSchema = "switchyard.compile-host-capabilities.v7"
const LinuxWireGuardPlanSchema = "switchyard.linux-host-plan.v7"
const LinuxWireGuardReleaseCompiler = "switchyard.linux-host.release.v7"
const LinuxWireGuardRangeInventorySchema = "switchyard.compile-host-inventory.v8"
const LinuxWireGuardRangeCapabilitiesSchema = "switchyard.compile-host-capabilities.v8"
const LinuxWireGuardRangePlanSchema = "switchyard.linux-host-plan.v8"
const LinuxWireGuardRangeReleaseCompiler = "switchyard.linux-host.release.v8"
const LinuxSelectorInventorySchema = "switchyard.compile-host-inventory.v9"
const LinuxSelectorCapabilitiesSchema = "switchyard.compile-host-capabilities.v9"
const LinuxSelectorPlanSchema = "switchyard.linux-host-plan.v9"
const LinuxSelectorReleaseCompiler = "switchyard.linux-host.release.v9"

func IsLinuxHostPlan(schema string) bool {
	return schema == LinuxHostPlanSchema || schema == LinuxTransportPlanSchema || schema == LinuxDestinationRangePlanSchema ||
		supportsSourceRanges(schema)
}

type LinuxHostCompilation struct {
	SchemaVersion string                  `json:"schemaVersion"`
	Inputs        domain.SnapshotManifest `json:"inputs"`
	IR            domain.ResolvedPolicy   `json:"ir"`
	NativePlans   []LinuxHostNativePlan   `json:"nativePlans"`
	Steps         []domain.NativePlanStep `json:"steps"`
	PlanHash      string                  `json:"planHash"`
}

type LinuxHostNativePlan struct {
	Program            domain.LinuxRoutedProgram `json:"program"`
	ForwardingNFT      json.RawMessage           `json:"forwardingNft"`
	PreroutingNFT      json.RawMessage           `json:"preroutingNft"`
	Paths              []domain.PathTraceResult  `json:"paths"`
	PrerequisiteScopes []LinuxHostScope          `json:"prerequisiteScopes,omitempty"`
	EgressAvailability []hostEgressCapability    `json:"egressAvailability,omitempty"`
	ExistingSNAT       []linuxHostSNAT           `json:"existingSnat,omitempty"`
}

type hostInventory struct {
	SchemaVersion string            `json:"schemaVersion"`
	Complete      bool              `json:"complete"`
	Ingress       []compileIngress  `json:"ingress"`
	Witnesses     []hostPathWitness `json:"witnesses"`
}

type hostPathWitness struct {
	SubjectID    string                  `json:"subjectId"`
	EgressID     string                  `json:"egressId"`
	NamespaceID  string                  `json:"namespaceId"`
	Path         domain.PathWitnessInput `json:"path"`
	Regions      *PathClassObservations  `json:"regions,omitempty"`
	Sources      *AddressClass           `json:"sources,omitempty"`
	Destinations *AddressClass           `json:"destinations,omitempty"`
}

type hostCapabilities struct {
	SchemaVersion string               `json:"schemaVersion"`
	Nodes         []hostNodeCapability `json:"nodes"`
}

type hostNodeCapability struct {
	NodeID             string                 `json:"nodeId"`
	NamespaceID        string                 `json:"namespaceId"`
	OwnerTenant        string                 `json:"ownerTenant"`
	NFTVersion         string                 `json:"nftVersion"`
	Prerouting         domain.LinuxRouteChain `json:"prerouting"`
	Forwarding         domain.LinuxRouteChain `json:"forwarding"`
	Egresses           []hostEgressCapability `json:"egresses"`
	WireGuardIntervals bool                   `json:"wireGuardIntervals,omitempty"`
	Return             *linuxReturnCapability `json:"return,omitempty"`
}

type hostEgressCapability struct {
	ID               string                     `json:"id"`
	LeaseID          string                     `json:"leaseId"`
	Interface        string                     `json:"interface"`
	RoutingContextID string                     `json:"routingContextId"`
	Gateway          netip.Addr                 `json:"gateway"`
	Family           domain.PathAddressFamily   `json:"family,omitempty"`
	WireGuard        *domain.LinuxWireGuardPath `json:"wireGuard,omitempty"`
	Mark             uint32                     `json:"mark"`
	Mask             uint32                     `json:"mask"`
	Table            uint32                     `json:"table"`
	LookupPriority   uint32                     `json:"lookupPriority"`
	TerminalPriority uint32                     `json:"terminalPriority"`
	State            string                     `json:"state,omitempty"`
}

type hostPathKey struct {
	scope                                            compileNodeScope
	subject, egress, iif                             string
	source, sourceLast, destination, destinationLast netip.Addr
}

type indexedHostPath struct {
	trace           domain.PathTraceResult
	length          uint32
	witness         hostPathWitness
	snat            *linuxHostSNAT
	wireGuardPrefix netip.Prefix
}

type hostObservations struct {
	ingresses  map[compileNodeScope][]domain.LinuxForwardBlock
	leases     map[compileNodeScope]hostNodeCapability
	witnesses  map[hostPathKey]indexedHostPath
	planSchema string
	nodeIDs    map[string]bool
	dns        []domain.LinuxStagedDNSPlan
	automatic  map[RouteScope][]domain.LinuxMeshSlot
}

// compileLinuxHostRoutes requires scoped managed sources and a blocked default.
// Transport-aware inventory supplies regional observations for each class.
func compileLinuxHostRoutes(tenant string, manifest domain.SnapshotManifest, byKind map[domain.SnapshotKind]domain.Snapshot, resolved domain.ResolvedPolicy) (LinuxHostCompilation, error) {
	var empty LinuxHostCompilation
	observed, err := readHostObservations(tenant, byKind)
	if err != nil {
		return empty, err
	}
	managedNodes := make(map[string][]LinuxHostScope)
	for scope := range observed.leases {
		managedNodes[scope.node] = append(managedNodes[scope.node], LinuxHostScope{NodeID: scope.node, NamespaceID: scope.namespace})
	}
	plans, err := lowerHostPlans(observed, resolved.Policy, managedNodes)
	if err != nil {
		return empty, err
	}
	if err := closeHostDependencies(plans); err != nil {
		return empty, err
	}
	result := LinuxHostCompilation{SchemaVersion: observed.planSchema, Inputs: manifest, IR: resolved, NativePlans: plans}
	for _, plan := range result.NativePlans {
		steps, err := bindHostPlan(plan)
		if err != nil {
			return empty, err
		}
		result.Steps = append(result.Steps, steps...)
	}
	ir, err := json.Marshal(resolved)
	if err != nil {
		return empty, err
	}
	identity, err := BindNativePlan(tenant, manifest, ir, result.Steps)
	if err != nil {
		return empty, err
	}
	result.PlanHash, result.Steps = identity.Hash, identity.Steps
	return result, nil
}

func lowerHostPlans(observed hostObservations, resolved domain.Policy, managedNodes map[string][]LinuxHostScope) ([]LinuxHostNativePlan, error) {
	return lowerHostPlansWithWitnesses(observed, resolved, managedNodes, nil)
}

type selectedLinuxPath func(compileNodeScope, domain.PathWitnessInput, domain.PathTraceResult) error

func lowerHostPlansWithWitnesses(observed hostObservations, resolved domain.Policy, managedNodes map[string][]LinuxHostScope,
	selected selectedLinuxPath,
) ([]LinuxHostNativePlan, error) {
	scopes := make([]compileNodeScope, 0, len(observed.ingresses))
	sourceCount := 0
	for scope, entries := range observed.ingresses {
		scopes = append(scopes, scope)
		sourceCount += len(entries)
	}
	policy, err := loadHostRoutePolicy(resolved, sourceCount, observed.planSchema)
	if err != nil {
		return nil, err
	}
	sort.Slice(scopes, func(i, j int) bool {
		if scopes[i].node != scopes[j].node {
			return scopes[i].node < scopes[j].node
		}
		return scopes[i].namespace < scopes[j].namespace
	})
	plans := make([]LinuxHostNativePlan, 0, len(scopes))
	var routeCount int
	for _, scope := range scopes {
		plan, err := lowerHostRoutes(scope, observed.leases[scope], observed.ingresses[scope], observed.witnesses, policy, managedNodes, selected)
		if err != nil {
			return nil, err
		}
		routeCount += len(plan.Program.Routes)
		if routeCount > maxHostRoutePairs {
			return nil, ErrPolicyClassLimit
		}
		plans = append(plans, plan)
	}
	if len(observed.witnesses) != 0 {
		return nil, CompileDiagnostic{Code: "unreachable-path", Field: "inventory.witnesses", Details: "path witness does not correspond to a routed host pair"}
	}
	return plans, nil
}

func readHostObservations(tenant string, byKind map[domain.SnapshotKind]domain.Snapshot) (hostObservations, error) {
	return readHostObservationsWithStagedReturn(tenant, byKind, false)
}

func readHostObservationsWithStagedReturn(tenant string, byKind map[domain.SnapshotKind]domain.Snapshot, staged bool) (hostObservations, error) {
	var empty hostObservations
	var inventory hostInventory
	if err := decodeBlockSnapshot(byKind[domain.SnapshotInventory], hostInventorySchema(), &inventory); err != nil {
		return empty, CompileDiagnostic{Code: "stale-input", Field: "inventory", Details: err.Error()}
	}
	var planSchema, capabilitySchema string
	switch inventory.SchemaVersion {
	case LinuxHostInventorySchema:
		planSchema, capabilitySchema = LinuxHostPlanSchema, LinuxHostCapabilitiesSchema
	case LinuxTransportInventorySchema:
		planSchema, capabilitySchema = LinuxTransportPlanSchema, LinuxTransportCapabilitiesSchema
	case LinuxDestinationRangeInventorySchema:
		planSchema, capabilitySchema = LinuxDestinationRangePlanSchema, LinuxDestinationRangeCapabilitiesSchema
	case LinuxSourceRangeInventorySchema:
		planSchema, capabilitySchema = LinuxSourceRangePlanSchema, LinuxSourceRangeCapabilitiesSchema
	case LinuxEgressChoiceInventorySchema:
		planSchema, capabilitySchema = LinuxEgressChoicePlanSchema, LinuxEgressChoiceCapabilitiesSchema
	case LinuxExistingNATInventorySchema:
		planSchema, capabilitySchema = LinuxExistingNATPlanSchema, LinuxExistingNATCapabilitiesSchema
	case LinuxWireGuardInventorySchema:
		planSchema, capabilitySchema = LinuxWireGuardPlanSchema, LinuxWireGuardCapabilitiesSchema
	case LinuxWireGuardRangeInventorySchema:
		planSchema, capabilitySchema = LinuxWireGuardRangePlanSchema, LinuxWireGuardRangeCapabilitiesSchema
	case LinuxSelectorInventorySchema:
		planSchema, capabilitySchema = LinuxSelectorPlanSchema, LinuxSelectorCapabilitiesSchema
	}
	if planSchema == "" || !inventory.Complete || len(inventory.Witnesses) > maxHostRoutePairs {
		return empty, CompileDiagnostic{Code: "stale-input", Field: "inventory", Details: "complete ingress inventory and scoped path witnesses are required"}
	}
	var capabilities hostCapabilities
	if err := decodeBlockSnapshot(byKind[domain.SnapshotCapabilities], hostCapabilitiesSchema(staged), &capabilities); err != nil {
		return empty, CompileDiagnostic{Code: "unsupported-capability", Field: "capabilities", Details: err.Error()}
	}
	if capabilities.SchemaVersion != capabilitySchema || len(capabilities.Nodes) > 1024 {
		return empty, CompileDiagnostic{Code: "unsupported-capability", Field: "capabilities", Details: "unknown Linux host capability snapshot"}
	}
	ingresses, err := blockClassifications(tenant, inventory.Ingress)
	if err != nil {
		return empty, err
	}
	leases, err := hostNodeLeases(tenant, capabilities.Nodes, planSchema)
	if err != nil {
		return empty, err
	}
	for _, ingress := range inventory.Ingress {
		if ingress.TenantID != tenant {
			continue
		}
		if _, ok := leases[compileNodeScope{ingress.NodeID, ingress.NamespaceID}]; !ok {
			return empty, CompileDiagnostic{Code: "unsupported-capability", NodeID: ingress.NodeID, Field: "capabilities.nodes", Details: "no scoped routing lease"}
		}
		for _, prefix := range ingress.Sources {
			if !supportedRoutedSource(prefix, planSchema) {
				return empty, hostRouteUnsupported("inventory.ingress.sources", "managed ingress addresses are outside the selected Linux capabilities")
			}
		}
	}
	witnesses, err := indexHostPaths(tenant, inventory.Witnesses, ingresses, leases, planSchema)
	if err != nil {
		return empty, err
	}
	nodeIDs := make(map[string]bool, len(capabilities.Nodes))
	for _, node := range capabilities.Nodes {
		nodeIDs[node.NodeID] = true
	}
	return hostObservations{ingresses: ingresses, leases: leases, witnesses: witnesses, planSchema: planSchema, nodeIDs: nodeIDs}, nil
}

func lowerHostRoutes(scope compileNodeScope, lease hostNodeCapability, sources []domain.LinuxForwardBlock,
	witnesses map[hostPathKey]indexedHostPath, policy hostRoutePolicy, nodes map[string][]LinuxHostScope,
	selected selectedLinuxPath,
) (LinuxHostNativePlan, error) {
	var empty LinuxHostNativePlan
	sort.Slice(sources, func(i, j int) bool {
		if sources[i].Interface != sources[j].Interface {
			return sources[i].Interface < sources[j].Interface
		}
		return sources[i].Source.Addr().Compare(sources[j].Source.Addr()) < 0
	})
	flows, err := policy.flows(sources)
	if err != nil {
		return empty, err
	}
	program := domain.LinuxRoutedProgram{NodeID: scope.node, NamespaceID: scope.namespace, NFTVersion: lease.NFTVersion, GuardNextHop: true,
		Prerouting: lease.Prerouting, Forwarding: lease.Forwarding, ManagedSources: sources,
		Routes: make([]domain.LinuxRouteSelection, 0, len(flows))}
	result := LinuxHostNativePlan{Paths: make([]domain.PathTraceResult, 0, len(flows))}
	switch {
	case supportsHostSelectors(policy.schema):
		// A selector version preinstalls every approved candidate, so its
		// routes follow the group's initial position instead of the legacy
		// first-available rewrite. Candidates stay selectable; health only
		// decides where the version starts.
		result.EgressAvailability = slices.Clone(lease.Egresses)
		slices.SortFunc(result.EgressAvailability, compareHostEgress)
		flows, program.Selectors, program.UnavailableEgresses, err = applyHostSelectors(flows, result.EgressAvailability)
		if err != nil {
			return empty, err
		}
	case supportsHostEgressChoices(policy.schema):
		result.EgressAvailability = slices.Clone(lease.Egresses)
		slices.SortFunc(result.EgressAvailability, compareHostEgress)
		flows, program.UnavailableEgresses, err = resolveHostEgressChoices(flows, result.EgressAvailability)
		if err != nil {
			return empty, err
		}
	}
	used := make(map[hostPathKey]bool)
	remote := make(map[LinuxHostScope]bool)
	selectors := make(map[string]domain.LinuxSelectorGroup, len(program.Selectors))
	for _, group := range program.Selectors {
		selectors[group.ID] = group
	}
	for _, flow := range flows {
		key := hostPathKey{scope: scope, subject: flow.subject, egress: flow.egress, iif: flow.ingress,
			source: flow.source, sourceLast: flow.sourceLast, destination: flow.destination, destinationLast: flow.destinationLast}
		witness, exists := witnesses[key]
		egress, ok := scopedHostEgress(lease.Egresses, flow.egress, flow.source.BitLen())
		if !ok {
			return empty, CompileDiagnostic{Code: "unsupported-capability", NodeID: scope.node, Field: "capabilities.nodes.egresses", Details: "no leased egress for the routed family"}
		}
		if !exists {
			return empty, CompileDiagnostic{Code: "unreachable-path", NodeID: scope.node, Field: "inventory.witnesses", Details: "route host pair has no witness of its selected egress and return"}
		}
		if flow.packets != nil {
			path, err := ValidateClassPathWitness(*flow.packets, witness.witness.Path, *witness.witness.Regions)
			if err != nil {
				return empty, CompileDiagnostic{Code: "unreachable-path", NodeID: scope.node, Field: "inventory.witnesses.regions", Details: err.Error()}
			}
			witness.trace = path
		}
		used[key] = true
		if err := collectHostDependencies(scope, witness.witness.Path.Trace, witness.trace, nodes, remote); err != nil {
			return empty, err
		}
		if selected != nil {
			if err := selected(scope, witness.witness.Path, witness.trace); err != nil {
				return empty, err
			}
		}
		// A policy group may switch only to a candidate whose forward and
		// return proof this version already verified. Every approved
		// candidate therefore needs its own witness, consumed here so the
		// release cannot leave an unproven switch in the dataplane.
		if group, groupSelected := selectors[selectorID(program.Selectors, flow)]; groupSelected {
			for _, candidate := range group.Candidates {
				if candidate.EgressID == flow.egress {
					continue
				}
				candidateKey := key
				candidateKey.egress = candidate.EgressID
				candidateWitness, ok := witnesses[candidateKey]
				if !ok {
					return empty, CompileDiagnostic{Code: "unreachable-path", NodeID: scope.node, Field: "inventory.witnesses",
						Details: "an approved candidate has no witness of its selected egress and return"}
				}
				if candidateWitness.witness.Sources != nil || candidateWitness.witness.Destinations != nil {
					return empty, CompileDiagnostic{Code: "unreachable-path", NodeID: scope.node, Field: "inventory.witnesses",
						Details: "an alternate candidate cannot widen the approved packet class"}
				}
				if err := collectHostDependencies(scope, candidateWitness.witness.Path.Trace, candidateWitness.trace, nodes, remote); err != nil {
					return empty, err
				}
				if selected != nil {
					if err := selected(scope, candidateWitness.witness.Path, candidateWitness.trace); err != nil {
						return empty, err
					}
				}
				used[candidateKey] = true
			}
		}
		if witness.snat != nil {
			snat := *witness.snat
			snat.RouteIndex = len(program.Routes)
			result.ExistingSNAT = append(result.ExistingSNAT, snat)
		}
		program.Routes = append(program.Routes, domain.LinuxRouteSelection{
			SubjectID: flow.subject, RuleID: flow.rule, SelectorID: selectorID(program.Selectors, flow),
			EgressID: flow.egress, EgressLeaseID: egress.LeaseID,
			Source: flow.source, SourceLast: flow.sourceLast, Destination: flow.destination, DestinationLast: flow.destinationLast,
			Ingress: flow.ingress, Egress: egress.Interface, Gateway: egress.Gateway, WireGuard: egress.WireGuard,
			WireGuardPrefix: witness.wireGuardPrefix,
			Mark:            egress.Mark, Mask: egress.Mask, Table: egress.Table, LookupPriority: egress.LookupPriority, TerminalPriority: egress.TerminalPriority,
			MaxPacketBytes: witness.length, Transport: flow.transport,
		})
		result.Paths = append(result.Paths, witness.trace)
	}
	for key := range used {
		delete(witnesses, key)
	}
	result.PrerequisiteScopes = sortedHostScopes(remote)
	forward, pre, err := RenderLinuxHostRouteNFT(program)
	if err != nil {
		return empty, err
	}
	result.Program, result.ForwardingNFT, result.PreroutingNFT = program, forward, pre
	return result, nil
}

func hostPathMatchesEgress(path domain.PathWitnessInput, egress hostEgressCapability, key hostPathKey, allowWireGuardRange bool) (netip.Prefix, bool) {
	start, found := startPathState(path.Trace.Forward)
	if !found || start.RoutingContextID != egress.RoutingContextID {
		return netip.Prefix{}, false
	}
	for _, hop := range path.ForwardHops {
		if hop.Selection.StateID != start.ID || hop.Selection.OutgoingInterfaceID != egress.Interface || hop.Gateway != egress.Gateway {
			continue
		}
		if egress.WireGuard == nil {
			return netip.Prefix{}, true
		}
		return directWireGuardPathMatches(*egress.WireGuard, path, hop, key, allowWireGuardRange)
	}
	return netip.Prefix{}, false
}

func indexHostPaths(tenant string, input []hostPathWitness, ingresses map[compileNodeScope][]domain.LinuxForwardBlock,
	leases map[compileNodeScope]hostNodeCapability, planSchema string) (map[hostPathKey]indexedHostPath, error) {
	diagnostic := CompileDiagnostic{Code: "unreachable-path", Field: "inventory.witnesses", Details: "invalid, duplicate or out-of-scope path witness"}
	result := make(map[hostPathKey]indexedHostPath, len(input))
	translations := make(map[netip.Addr]hostNATSource)
	managed := make(map[string]bool, len(leases))
	for scope := range leases {
		managed[scope.node] = true
	}
	for _, witness := range input {
		path := witness.Path
		start, found := startPathState(path.Trace.Forward)
		if !found || path.Trace.TenantID != tenant || !path.Trace.Forward.Complete || !path.Trace.Return.Complete ||
			!validPlanID(witness.SubjectID) || !validPlanID(witness.EgressID) || !validPlanID(witness.NamespaceID) ||
			!supportedRoutedSource(path.IngressSourceRange, planSchema) || len(path.NATLeases) != 0 && !supportsExistingNAT(planSchema) || len(path.ForwardHops) == 0 ||
			len(path.ReturnHops) == 0 || (planSchema != LinuxHostPlanSchema) != (witness.Regions != nil) {
			return nil, diagnostic
		}
		packetIndex := slices.IndexFunc(path.PacketContexts, func(packet domain.PathPacketContext) bool {
			return packet.ID == start.PacketContextID
		})
		if packetIndex < 0 {
			return nil, diagnostic
		}
		packet := path.PacketContexts[packetIndex]
		if !path.IngressSourceRange.Contains(packet.Source) || !packet.Destination.IsGlobalUnicast() {
			return nil, diagnostic
		}
		scope := compileNodeScope{start.NodeID, witness.NamespaceID}
		key := hostPathKey{scope: scope, subject: witness.SubjectID, egress: witness.EgressID, iif: start.IngressInterfaceID,
			source: packet.Source, destination: packet.Destination}
		if bounds := witness.Sources; bounds != nil {
			if !supportsSourceRanges(planSchema) || bounds.First != packet.Source || bounds.First == bounds.Last ||
				!domain.ValidLinuxUnicastRange(bounds.First, bounds.Last) || !path.IngressSourceRange.Contains(bounds.Last) {
				return nil, diagnostic
			}
			key.sourceLast = bounds.Last
		}
		if bounds := witness.Destinations; bounds != nil {
			if (planSchema != LinuxDestinationRangePlanSchema && !supportsSourceRanges(planSchema)) ||
				bounds.First != packet.Destination || bounds.First == bounds.Last || !domain.ValidLinuxUnicastRange(bounds.First, bounds.Last) {
				return nil, diagnostic
			}
			key.destinationLast = bounds.Last
		}
		_, duplicate := result[key]
		egress, leased := scopedHostEgress(leases[scope].Egresses, witness.EgressID, packet.Source.BitLen())
		observed := slices.ContainsFunc(ingresses[scope], func(source domain.LinuxForwardBlock) bool {
			return source.Interface == key.iif && source.SubjectID == key.subject && source.Source == path.IngressSourceRange
		})
		interval := key.sourceLast.IsValid() || key.destinationLast.IsValid()
		allowWireGuardRange := (planSchema == LinuxWireGuardRangePlanSchema || planSchema == LinuxSelectorPlanSchema) && leases[scope].WireGuardIntervals
		if leased && egress.WireGuard != nil && interval && !allowWireGuardRange {
			return nil, CompileDiagnostic{Code: "unsupported-capability", NodeID: scope.node,
				Field: "capabilities.nodes.wireGuardIntervals", Details: "the selected WireGuard route requires interval capability"}
		}
		wireGuardPrefix, pathMatches := hostPathMatchesEgress(path, egress, key, allowWireGuardRange)
		if duplicate || !observed || !leased || !pathMatches {
			return nil, diagnostic
		}
		trace, err := ValidatePathWitness(path)
		if err != nil {
			return nil, CompileDiagnostic{Code: "unreachable-path", NodeID: scope.node, Field: "inventory.witnesses", Details: err.Error()}
		}
		snat, err := existingHostSNAT(path, key, managed, translations)
		if err != nil {
			return nil, err
		}
		result[key] = indexedHostPath{trace: trace, length: packet.Length, witness: witness, snat: snat, wireGuardPrefix: wireGuardPrefix}
	}
	return result, nil
}

func supportedRoutedSource(prefix netip.Prefix, planSchema string) bool {
	return routeHost(prefix) || supportsSourceRanges(planSchema) && routedUnicastPrefix(prefix)
}

func supportsSourceRanges(planSchema string) bool {
	return planSchema == LinuxSourceRangePlanSchema || supportsHostEgressChoices(planSchema)
}

func supportsHostEgressChoices(planSchema string) bool {
	return planSchema == LinuxEgressChoicePlanSchema || supportsExistingNAT(planSchema)
}

func supportsExistingNAT(planSchema string) bool {
	return planSchema == LinuxExistingNATPlanSchema || supportsWireGuard(planSchema)
}

func supportsWireGuard(planSchema string) bool {
	return planSchema == LinuxWireGuardPlanSchema || planSchema == LinuxWireGuardRangePlanSchema || planSchema == LinuxSelectorPlanSchema
}

func isWireGuardCompiler(version string) bool {
	return version == LinuxWireGuardReleaseCompiler || version == LinuxWireGuardRangeReleaseCompiler || version == LinuxSelectorReleaseCompiler
}

func startPathState(path domain.DirectionalPathInput) (domain.ForwardingState, bool) {
	for _, state := range path.States {
		if state.ID == path.StartStateID {
			return state, true
		}
	}
	return domain.ForwardingState{}, false
}

func scopedHostEgress(egresses []hostEgressCapability, id string, bits int) (hostEgressCapability, bool) {
	for _, egress := range egresses {
		if egress.ID == id && egress.familyBits() == bits {
			return egress, true
		}
	}
	return hostEgressCapability{}, false
}

func bindHostPlan(plan LinuxHostNativePlan) ([]domain.NativePlanStep, error) {
	return bindHostPlanWithPrerequisites(plan, func(remote LinuxHostScope) string { return hostStepID(remote, domain.ActivateIngress) })
}

func bindHostPlanWithPrerequisites(plan LinuxHostNativePlan, activationID func(LinuxHostScope) string) ([]domain.NativePlanStep, error) {
	p := plan.Program
	data := []struct {
		stage    domain.NativeStage
		artifact any
	}{
		{domain.PrepareEgress, p.Routes},
		{domain.PrepareReturn, plan.Paths},
		{domain.ProtectIngress, plan.ForwardingNFT},
		{domain.ActivateIngress, plan},
	}
	steps := make([]domain.NativePlanStep, 0, len(data))
	for _, entry := range data {
		raw, err := json.Marshal(entry.artifact)
		if err != nil {
			return nil, err
		}
		digest := sha256.Sum256(raw)
		steps = append(steps, domain.NativePlanStep{ID: hostStepID(plan.scope(), entry.stage), NodeID: p.NodeID, Stage: entry.stage, ArtifactDigest: hex.EncodeToString(digest[:])})
	}
	steps[3].Prerequisites = []string{steps[0].ID, steps[1].ID, steps[2].ID}
	if err := addRoutePrerequisites(&steps[3], plan.scope(), plan.PrerequisiteScopes, activationID); err != nil {
		return nil, err
	}
	return steps, nil
}

func hostNodeLeases(tenant string, nodes []hostNodeCapability, planSchema string) (map[compileNodeScope]hostNodeCapability, error) {
	leases := make(map[compileNodeScope]hostNodeCapability)
	for _, node := range nodes {
		scope := compileNodeScope{node.NodeID, node.NamespaceID}
		if !validPlanID(node.NodeID) || !validPlanID(node.NamespaceID) || !validPlanID(node.OwnerTenant) ||
			!validPlanID(node.NFTVersion) || !validRouteChain(node.Prerouting) || !validRouteChain(node.Forwarding) ||
			(node.Prerouting.Table == node.Forwarding.Table && node.Prerouting.Chain == node.Forwarding.Chain) ||
			node.WireGuardIntervals && planSchema != LinuxWireGuardRangePlanSchema && planSchema != LinuxSelectorPlanSchema ||
			!validHostEgressCapabilities(node.Egresses, planSchema) || node.Return != nil && !node.Return.valid() {
			return nil, routeOwnershipError(scope.node, "ambiguous or incomplete scoped capability")
		}
		if node.OwnerTenant == tenant {
			if _, exists := leases[scope]; exists {
				return nil, routeOwnershipError(scope.node, "multiple lease records cover this tenant scope")
			}
			leases[scope] = node
		}
	}
	for _, node := range nodes {
		if node.OwnerTenant == tenant {
			continue
		}
		scope := compileNodeScope{node.NodeID, node.NamespaceID}
		owned, exists := leases[scope]
		if exists && hostLeasesConflict(owned, node) {
			return nil, routeOwnershipError(scope.node, "another tenant claims the same native resource")
		}
	}
	return leases, nil
}

func hostLeasesConflict(a, b hostNodeCapability) bool {
	for _, left := range []domain.LinuxRouteChain{a.Prerouting, a.Forwarding} {
		for _, right := range []domain.LinuxRouteChain{b.Prerouting, b.Forwarding} {
			if (left.Table == right.Table && left.Chain == right.Chain) || left.LeaseID == right.LeaseID {
				return true
			}
		}
	}
	for _, left := range a.Egresses {
		for _, right := range b.Egresses {
			if left.LeaseID == right.LeaseID || left.Mask&right.Mask != 0 {
				return true
			}
			sameFamily := left.familyBits() == right.familyBits()
			if sameFamily && (left.Table == right.Table || left.LookupPriority == right.LookupPriority ||
				left.LookupPriority == right.TerminalPriority || left.TerminalPriority == right.LookupPriority ||
				left.TerminalPriority == right.TerminalPriority) {
				return true
			}
		}
	}
	return false
}

func routeOwnershipError(node, details string) error {
	return CompileDiagnostic{Code: "ownership-conflict", NodeID: node, Field: "capabilities.nodes", Details: details}
}

func validHostRouteSlots(mark, mask, table, lookup, terminal uint32) bool {
	return mark != 0 && mask != 0 && mark & ^mask == 0 &&
		table != 0 && table != 253 && table != 254 && table != 255 &&
		lookup != 0 && lookup < terminal
}

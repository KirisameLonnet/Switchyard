package compiler

import (
	"encoding/json"
	"slices"

	"switchyard/internal/domain"
)

const (
	MixedRouteReleaseCompiler    = "switchyard.mixed-route.release.v1"
	MixedRoutePlanSchema         = "switchyard.mixed-route-plan.v1"
	MixedRouteInventorySchema    = "switchyard.compile-mixed-inventory.v1"
	MixedRouteCapabilitiesSchema = "switchyard.compile-mixed-capabilities.v1"
)

type mixedRouteIR struct {
	Policy          domain.ResolvedPolicy     `json:"resolvedPolicy"`
	LinuxPlanSchema string                    `json:"linuxPlanSchema"`
	Mesh            []MeshPathPin             `json:"mesh,omitempty"`
	MeshRetirement  uint64                    `json:"meshRetirementRevision,string,omitempty"`
	PFDNSConditions []domain.DNSRuleCondition `json:"pfDnsConditions,omitempty"`
}

type mixedRouteCompilation struct {
	SchemaVersion string                  `json:"schemaVersion"`
	Inputs        domain.SnapshotManifest `json:"inputs"`
	IR            mixedRouteIR            `json:"ir"`
	Linux         []LinuxHostNativePlan   `json:"linux"`
	OPNsense      []OPNsenseNativePlan    `json:"opnsense"`
	Steps         []domain.NativePlanStep `json:"steps"`
	PlanHash      string                  `json:"planHash"`
}

type mixedObservation struct {
	SchemaVersion string          `json:"schemaVersion"`
	Linux         json.RawMessage `json:"linux"`
	OPNsense      json.RawMessage `json:"opnsense"`
}

type mixedCapabilityObservation struct {
	mixedObservation
	LinuxDNS []domain.LinuxStagedDNSPlan `json:"linuxDns,omitempty"`
}

func mixedObservationSchema(linux, opnsense *intentJSONSchema) *intentJSONSchema {
	return intentObjectSchema(map[string]intentJSONField{
		"schemaVersion": required(&intentJSONSchema{kind: intentString}),
		"linux":         required(linux),
		"opnsense":      required(opnsense),
	})
}

func readMixedObservations(tenant string, byKind map[domain.SnapshotKind]domain.Snapshot) (hostObservations, opnsenseObservations, error) {
	return readMixedObservationVersion(tenant, byKind, MixedRouteInventorySchema, MixedRouteCapabilitiesSchema)
}

func readMixedObservationVersion(tenant string, byKind map[domain.SnapshotKind]domain.Snapshot, inventoryVersion, capabilitiesVersion string) (hostObservations, opnsenseObservations, error) {
	var inventory mixedObservation
	var capabilities mixedCapabilityObservation
	inventoryShape := mixedObservationSchema(hostInventorySchema(), opnsenseInventorySchema())
	if err := decodeBlockSnapshot(byKind[domain.SnapshotInventory], inventoryShape, &inventory); err != nil ||
		inventory.SchemaVersion != inventoryVersion {
		return hostObservations{}, opnsenseObservations{}, CompileDiagnostic{
			Code: "stale-input", Field: "inventory", Details: "complete Linux and OPNsense inventory sections are required",
		}
	}
	staged := capabilitiesVersion == MixedRouteCapabilitiesSchemaV2
	capabilityShape := mixedObservationSchema(hostCapabilitiesSchema(staged), opnsenseCapabilitiesSchema())
	if staged {
		capabilityShape.fields["linuxDns"] = optional(stagedDNSCapabilitySchema())
	}
	if err := decodeBlockSnapshot(byKind[domain.SnapshotCapabilities], capabilityShape, &capabilities); err != nil ||
		capabilities.SchemaVersion != capabilitiesVersion {
		return hostObservations{}, opnsenseObservations{}, CompileDiagnostic{
			Code: "unsupported-capability", Field: "capabilities", Details: "complete Linux and OPNsense capability sections are required",
		}
	}
	// The outer snapshots bind the original bytes and versions in PlanHash.
	// Backend readers only consume their validated portion of those snapshots.
	section := func(inv, caps json.RawMessage) map[domain.SnapshotKind]domain.Snapshot {
		return map[domain.SnapshotKind]domain.Snapshot{
			domain.SnapshotInventory:    {Content: inv},
			domain.SnapshotCapabilities: {Content: caps},
		}
	}
	host, err := readHostObservationsWithStagedReturn(tenant, section(inventory.Linux, capabilities.Linux), staged)
	if err != nil {
		return hostObservations{}, opnsenseObservations{}, err
	}
	host.dns = capabilities.LinuxDNS
	pf, err := readOPNsenseObservations(tenant, section(inventory.OPNsense, capabilities.OPNsense))
	if err != nil {
		return hostObservations{}, opnsenseObservations{}, err
	}
	var overlap string
	for scope := range pf.rules {
		if host.nodeIDs[scope.node] && (overlap == "" || scope.node < overlap) {
			overlap = scope.node
		}
	}
	if overlap != "" {
		return hostObservations{}, opnsenseObservations{}, CompileDiagnostic{Code: "ownership-conflict", NodeID: overlap,
			Field: "capabilities", Details: "one node cannot be lowered for both Linux and OPNsense"}
	}
	return host, pf, nil
}

func compileMixedRoutes(tenant string, manifest domain.SnapshotManifest, byKind map[domain.SnapshotKind]domain.Snapshot,
	resolved domain.ResolvedPolicy,
) (mixedRouteCompilation, error) {
	var empty mixedRouteCompilation
	host, pf, err := readMixedObservations(tenant, byKind)
	if err != nil {
		return empty, err
	}
	managed := make(map[string][]RouteScope)
	for scope := range host.leases {
		local := RouteScope{scope.node, scope.namespace}
		managed[scope.node] = append(managed[scope.node], local)
	}
	pfScopes := make([]RouteScope, 0, len(pf.rules))
	for scope := range pf.rules {
		pfScopes = append(pfScopes, RouteScope{scope.node, scope.namespace})
	}
	slices.SortFunc(pfScopes, compareHostScopes)
	for _, scope := range pfScopes {
		managed[scope.NodeID] = []RouteScope{scope}
	}
	result := mixedRouteCompilation{SchemaVersion: MixedRoutePlanSchema, Inputs: manifest, IR: mixedRouteIR{Policy: resolved, LinuxPlanSchema: host.planSchema}}
	result.Linux, err = lowerHostPlans(host, resolved.Policy, managed)
	if err != nil {
		return empty, err
	}
	if len(result.Linux)+len(pfScopes) > maxPlanSteps/4 {
		return empty, ErrPolicyClassLimit
	}
	direct := make(map[RouteScope][]RouteScope, len(result.Linux)+len(pfScopes))
	for _, plan := range result.Linux {
		for _, snat := range plan.ExistingSNAT {
			if len(managed[snat.NodeID]) != 0 {
				return empty, CompileDiagnostic{Code: "ownership-conflict", NodeID: snat.NodeID,
					Field: "inventory.witnesses", Details: "an existing NAT path cannot be assumed unchanged on a managed node"}
			}
		}
		direct[plan.scope()] = plan.PrerequisiteScopes
	}
	classes := 0
	for _, scope := range pfScopes {
		local := compileNodeScope{scope.NodeID, scope.NamespaceID}
		remote := make(map[RouteScope]bool)
		plan, err := pf.lower(local, resolved.Policy, &classes, func(witness domain.PathWitnessInput, selected domain.PathTraceResult, _ domain.OPNsenseFilterRule) error {
			return collectHostDependencies(local, witness.Trace, selected, managed, remote)
		})
		if err != nil {
			return empty, err
		}
		direct[scope] = sortedHostScopes(remote)
		result.OPNsense = append(result.OPNsense, plan)
	}
	closed, err := closeRouteDependencies(direct)
	if err != nil {
		return empty, err
	}
	for i := range result.Linux {
		plan := &result.Linux[i]
		plan.PrerequisiteScopes = closed[plan.scope()]
	}
	for i := range result.OPNsense {
		plan := &result.OPNsense[i]
		plan.PrerequisiteScopes = closed[plan.scope()]
	}
	steps, err := mixedRouteSteps(result.Linux, result.OPNsense)
	if err != nil {
		return empty, err
	}
	ir, err := json.Marshal(result.IR)
	if err != nil {
		return empty, ErrCompile
	}
	identity, err := BindNativePlan(tenant, manifest, ir, steps)
	if err != nil {
		return empty, err
	}
	result.PlanHash, result.Steps = identity.Hash, identity.Steps
	return result, nil
}

func mixedRouteSteps(linuxPlans []LinuxHostNativePlan, pfPlans []OPNsenseNativePlan) ([]domain.NativePlanStep, error) {
	active := make(map[RouteScope]string, len(linuxPlans)+len(pfPlans))
	for _, plan := range linuxPlans {
		active[plan.scope()] = hostStepID(plan.scope(), domain.ActivateIngress)
	}
	for _, plan := range pfPlans {
		active[plan.scope()] = opnsenseStepID(plan.scope(), domain.ActivateIngress)
	}
	activationID := func(scope RouteScope) string { return active[scope] }
	steps := make([]domain.NativePlanStep, 0, 4*len(active))
	for _, plan := range linuxPlans {
		proof, err := bindHostPlanWithPrerequisites(plan, activationID)
		if err != nil {
			return nil, err
		}
		steps = append(steps, proof...)
	}
	for _, plan := range pfPlans {
		proof, err := bindOPNsensePlan(plan)
		if err != nil {
			return nil, err
		}
		if err := addRoutePrerequisites(&proof[3], plan.scope(), plan.PrerequisiteScopes, activationID); err != nil {
			return nil, err
		}
		steps = append(steps, proof...)
	}
	return steps, nil
}

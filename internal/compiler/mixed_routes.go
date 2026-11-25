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
	Policy          domain.ResolvedPolicy `json:"resolvedPolicy"`
	LinuxPlanSchema string                `json:"linuxPlanSchema"`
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

func mixedObservationSchema(linux, opnsense *intentJSONSchema) *intentJSONSchema {
	return intentObjectSchema(map[string]intentJSONField{
		"schemaVersion": required(&intentJSONSchema{kind: intentString}),
		"linux":         required(linux),
		"opnsense":      required(opnsense),
	})
}

func readMixedObservations(tenant string, byKind map[domain.SnapshotKind]domain.Snapshot) (hostObservations, opnsenseObservations, error) {
	var inventory, capabilities mixedObservation
	inventoryShape := mixedObservationSchema(hostInventorySchema(), opnsenseInventorySchema())
	if err := decodeBlockSnapshot(byKind[domain.SnapshotInventory], inventoryShape, &inventory); err != nil ||
		inventory.SchemaVersion != MixedRouteInventorySchema {
		return hostObservations{}, opnsenseObservations{}, CompileDiagnostic{
			Code: "stale-input", Field: "inventory", Details: "complete Linux and OPNsense inventory sections are required",
		}
	}
	capabilityShape := mixedObservationSchema(hostCapabilitiesSchema(), opnsenseCapabilitiesSchema())
	if err := decodeBlockSnapshot(byKind[domain.SnapshotCapabilities], capabilityShape, &capabilities); err != nil ||
		capabilities.SchemaVersion != MixedRouteCapabilitiesSchema {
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
	host, err := readHostObservations(tenant, section(inventory.Linux, capabilities.Linux))
	if err != nil {
		return hostObservations{}, opnsenseObservations{}, err
	}
	pf, err := readOPNsenseObservations(tenant, section(inventory.OPNsense, capabilities.OPNsense))
	return host, pf, err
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
		if host.nodeIDs[scope.NodeID] {
			return empty, CompileDiagnostic{Code: "ownership-conflict", NodeID: scope.NodeID,
				Field: "capabilities", Details: "one node cannot be lowered for both Linux and OPNsense"}
		}
		managed[scope.NodeID] = []RouteScope{scope}
	}
	result := mixedRouteCompilation{SchemaVersion: MixedRoutePlanSchema, Inputs: manifest, IR: mixedRouteIR{resolved, host.planSchema}}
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
		plan, err := pf.lower(local, resolved.Policy, &classes, func(input domain.PathTraceInput, selected domain.PathTraceResult) error {
			return collectHostDependencies(local, input, selected, managed, remote)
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
	activationID := func(scope RouteScope) string {
		if _, isOPNsense := pf.rules[compileNodeScope{scope.NodeID, scope.NamespaceID}]; isOPNsense {
			return opnsenseStepID(scope, domain.ActivateIngress)
		}
		return hostStepID(scope, domain.ActivateIngress)
	}
	for i := range result.Linux {
		plan := &result.Linux[i]
		plan.PrerequisiteScopes = closed[plan.scope()]
		steps, err := bindHostPlanWithPrerequisites(*plan, activationID)
		if err != nil {
			return empty, err
		}
		result.Steps = append(result.Steps, steps...)
	}
	for i := range result.OPNsense {
		plan := &result.OPNsense[i]
		plan.PrerequisiteScopes = closed[plan.scope()]
		steps, err := bindOPNsensePlan(*plan)
		if err != nil {
			return empty, err
		}
		for _, scope := range plan.PrerequisiteScopes {
			steps[3].Prerequisites = append(steps[3].Prerequisites, activationID(scope))
		}
		result.Steps = append(result.Steps, steps...)
	}
	ir, err := json.Marshal(result.IR)
	if err != nil {
		return empty, ErrCompile
	}
	identity, err := BindNativePlan(tenant, manifest, ir, result.Steps)
	if err != nil {
		return empty, err
	}
	result.PlanHash, result.Steps = identity.Hash, identity.Steps
	return result, nil
}

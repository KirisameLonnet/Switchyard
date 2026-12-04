package compiler

import (
	"encoding/json"
	"reflect"
	"slices"
	"time"

	"switchyard/internal/domain"
)

// PrepareInitialMixedMeshInputs builds the first input generation for a new
// policy from signed Linux pools or a directly prepared appliance pair.
func PrepareInitialMixedMeshInputs(tenant, resource string, path MeshRouteInput, now time.Time) (domain.CompilationInputs, error) {
	var empty domain.CompilationInputs
	if path.BaseRevision != 0 || !validPlanID(resource) {
		return empty, ErrUnverifiedPath
	}
	pin, err := bindMeshPath(tenant, path)
	if err != nil {
		return empty, err
	}
	host := hostCapabilities{SchemaVersion: LinuxWireGuardCapabilitiesSchema, Nodes: []hostNodeCapability{}}
	data := mixedMeshCapabilities{mixedCapabilityObservation: mixedCapabilityObservation{mixedObservation: mixedObservation{
		SchemaVersion: MixedRouteCapabilitiesSchemaV3,
	}}}
	data.Linux, err = json.Marshal(host)
	if err != nil {
		return empty, err
	}
	if err := addSignedMeshPools(tenant, &data, pin, path); err != nil {
		return empty, err
	}
	if len(data.MeshPools) == 0 {
		if !pin.directPreparedAppliances() || path.PreparedPF == nil || path.OpenWrt == nil {
			return empty, ErrUnverifiedPath
		}
		// PrepareMixedMeshInputs checks both signed preparations against
		// this pinned path before publishing the first generation.
		data.Mesh = []MeshRouteInput{path}
	}
	inventory, err := json.Marshal(hostInventory{SchemaVersion: LinuxWireGuardInventorySchema, Complete: true,
		Ingress: []compileIngress{}, Witnesses: []hostPathWitness{}})
	if err != nil {
		return empty, err
	}
	snapshot := func(kind domain.SnapshotKind, value any) (domain.Snapshot, error) {
		content, err := json.Marshal(value)
		hash := policyDigest(content)
		return domain.Snapshot{Kind: kind, Content: content, Version: "mesh-" + hash, Digest: hash}, err
	}
	inputs := domain.CompilationInputs{TenantID: tenant, ResourceID: resource}
	inputs.Inventory, err = snapshot(domain.SnapshotInventory, struct {
		SchemaVersion string          `json:"schemaVersion"`
		Linux         json.RawMessage `json:"linux"`
	}{MixedRouteInventorySchemaV2, inventory})
	if err != nil {
		return empty, err
	}
	inputs.Capabilities, err = snapshot(domain.SnapshotCapabilities, data)
	if err != nil {
		return empty, err
	}
	inputs.Sources, err = snapshot(domain.SnapshotSources, domain.IPRuleSourceSnapshot{
		SchemaVersion: IPRuleSourcesCompileSchema, TenantID: tenant, Sources: []domain.IPRuleSourceVersion{},
	})
	if err != nil {
		return empty, err
	}
	return PrepareMixedMeshInputs(inputs, path, now)
}

func (p MeshPathPin) directPreparedAppliances() bool {
	return len(p.Forward) == 2 && len(p.Return) == 2 && p.Forward[0] == p.Return[1] && p.Forward[1] == p.Return[0] &&
		p.PreparedPFOrigin.Valid() && p.Terminal == RoutePlatformOpenWrt
}

func directPreparedAppliancePaths(pins []MeshPathPin) bool {
	return len(pins) != 0 && !slices.ContainsFunc(pins, func(p MeshPathPin) bool { return !p.directPreparedAppliances() })
}

func addSignedMeshPools(tenant string, data *mixedMeshCapabilities, pin MeshPathPin, path MeshRouteInput) error {
	var host hostCapabilities
	if err := decodeBlockSnapshot(domain.Snapshot{Content: data.Linux}, hostCapabilitiesSchema(true), &host); err != nil ||
		host.SchemaVersion != LinuxWireGuardCapabilitiesSchema {
		return ErrUnverifiedPath
	}
	for i, scope := range pin.Forward {
		if i == 0 && pin.hasPFOrigin() || i == len(pin.Forward)-1 && pin.Terminal == RoutePlatformOpenWrt ||
			slices.ContainsFunc(data.MeshPools, func(pool LinuxMeshAllocation) bool { return pool.Scope == scope }) {
			continue
		}
		capacity := meshReportCapacity(path.Reports, scope, path.ObservedAt)
		if capacity == nil {
			return mixedPathDiagnostic(scope, "the Linux node has no signed, unused mesh deployment")
		}
		host.Nodes = append(host.Nodes, hostNodeCapability{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, OwnerTenant: tenant,
			NFTVersion: capacity.NFTVersion, Prerouting: capacity.Prerouting, Forwarding: capacity.Forwarding,
			Egresses: []hostEgressCapability{}})
		data.MeshPools = append(data.MeshPools, LinuxMeshAllocation{Scope: scope, Pool: capacity.Pool, Uplinks: capacity.Uplinks})
	}
	slices.SortFunc(host.Nodes, func(a, b hostNodeCapability) int {
		return compareHostScopes(RouteScope{a.NodeID, a.NamespaceID}, RouteScope{b.NodeID, b.NamespaceID})
	})
	slices.SortFunc(data.MeshPools, func(a, b LinuxMeshAllocation) int { return compareHostScopes(a.Scope, b.Scope) })
	var err error
	data.Linux, err = json.Marshal(host)
	return err
}

func meshReportCapacity(reports []MeshNativeReports, scope RouteScope, stamp time.Time) *domain.InventoryLinuxMeshCapacity {
	var found *domain.InventoryLinuxMeshCapacity
	for _, report := range reports {
		if report.Signer.Scope.NodeID != scope.NodeID || report.Signer.Scope.NamespaceID != scope.NamespaceID {
			continue
		}
		for _, view := range report.Observations {
			if view.Freshness != domain.InventoryFresh || view.LastObservation == nil {
				continue
			}
			o := view.LastObservation.Observation
			if o.Scope.NodeRecoveryScope != report.Signer.Scope || o.Source.Kind != domain.InventoryLinuxNetlink ||
				!o.FreshAt(stamp) || o.Snapshot.LinuxMesh == nil {
				continue
			}
			if !o.Snapshot.LinuxMesh.Valid() || found != nil && !reflect.DeepEqual(found, o.Snapshot.LinuxMesh) {
				return nil
			}
			found = o.Snapshot.LinuxMesh
		}
	}
	return found
}

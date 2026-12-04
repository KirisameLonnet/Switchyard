package compiler

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"

	"switchyard/internal/domain"
)

// LinuxMeshAllocation authorizes a native pool and its uplinks once per node.
// Policy authors select registered devices and exits within those bounds.
type LinuxMeshAllocation struct {
	Scope   RouteScope           `json:"scope"`
	Pool    domain.LinuxMeshPool `json:"pool"`
	Uplinks []LinuxMeshUplink    `json:"uplinks"`
}

type LinuxMeshUplink = domain.LinuxMeshUplink

func meshAllocators(tenant string, caps hostCapabilities, declared []LinuxMeshAllocation) (map[RouteScope]LinuxMeshAllocation, error) {
	result := make(map[RouteScope]LinuxMeshAllocation, len(declared))
	for _, node := range declared {
		if _, exists := result[node.Scope]; exists || !node.Pool.Valid() || len(node.Uplinks) == 0 || len(node.Uplinks) > 16 ||
			!slices.ContainsFunc(caps.Nodes, func(entry hostNodeCapability) bool {
				return entry.NodeID == node.Scope.NodeID && entry.NamespaceID == node.Scope.NamespaceID && entry.OwnerTenant == tenant
			}) {
			return nil, mixedPathDiagnostic(node.Scope, "there is no distinct owned native pool for this scope")
		}
		const ipv4, ipv6 = 1, 2
		families := map[string]int{}
		for _, uplink := range node.Uplinks {
			if !validLinuxInterface(uplink.Interface) ||
				uplink.WireGuard != nil && (!uplink.WireGuard.Valid() || uplink.WireGuard.Local.Interface != uplink.Interface || uplink.WireGuard.RouteProtocol != "static" || uplink.ConnectedPrefix.IsValid()) ||
				uplink.WireGuard == nil && (!uplink.ConnectedPrefix.IsValid() || uplink.ConnectedPrefix != uplink.ConnectedPrefix.Masked() || uplink.ConnectedPrefix.Addr().Is4In6()) {
				return nil, mixedPathDiagnostic(node.Scope, "the pool has an invalid or ambiguous native uplink")
			}
			family := ipv4
			if uplink.WireGuard != nil {
				family = ipv4 | ipv6
			} else if uplink.ConnectedPrefix.Addr().Is6() {
				family = ipv6
			}
			if families[uplink.Interface]&family != 0 {
				return nil, mixedPathDiagnostic(node.Scope, "the pool has an ambiguous uplink for the address family")
			}
			families[uplink.Interface] |= family
		}
		result[node.Scope] = node
	}
	return result, nil
}

func populateOwnedMeshRoutes(tenant string, inventory, capabilities json.RawMessage, inputs []MeshRouteInput, pins []MeshPathPin,
	pools []LinuxMeshAllocation,
) (hostObservations, error) {
	var inv hostInventory
	var caps hostCapabilities
	if decodeBlockSnapshot(domain.Snapshot{Content: inventory}, hostInventorySchema(), &inv) != nil ||
		decodeBlockSnapshot(domain.Snapshot{Content: capabilities}, hostCapabilitiesSchema(true), &caps) != nil ||
		inv.SchemaVersion != LinuxWireGuardInventorySchema || caps.SchemaVersion != LinuxWireGuardCapabilitiesSchema || !inv.Complete {
		return hostObservations{}, CompileDiagnostic{Code: "unsupported-capability", Field: "capabilities.meshPools",
			Details: "automatic mesh pools require the scoped WireGuard Linux inventory and leases"}
	}
	allocators, err := meshAllocators(tenant, caps, pools)
	if err != nil {
		return hostObservations{}, err
	}
	automatic := make(map[RouteScope][]domain.LinuxMeshSlot)
	for i, input := range inputs {
		pin := pins[i]
		path, err := rederiveMeshPath(input)
		if err != nil {
			return hostObservations{}, err
		}
		for j, scope := range pin.Forward {
			allocator, exists := allocators[scope]
			if !exists {
				continue
			}
			node := &caps.Nodes[slices.IndexFunc(caps.Nodes, func(entry hostNodeCapability) bool {
				return entry.NodeID == scope.NodeID && entry.NamespaceID == scope.NamespaceID && entry.OwnerTenant == tenant
			})]
			pathWitness, uplink, err := meshOwnedWitness(input, pin, path, scope, j, allocator.Uplinks)
			if err != nil {
				return hostObservations{}, err
			}
			if err := appendOwnedMeshRoute(&inv, node, input, scope, pathWitness, uplink, allocator.Pool, automatic); err != nil {
				return hostObservations{}, err
			}
		}
	}
	if len(inv.Ingress) == 0 && len(inv.Witnesses) == 0 {
		// An existing policy can own Linux pools even if no path in this
		// candidate crosses them. Keep those leases without fabricating
		// Linux ingress or requiring an unused transit scope.
		leases, err := hostNodeLeases(tenant, caps.Nodes, LinuxWireGuardPlanSchema)
		return hostObservations{leases: leases, planSchema: LinuxWireGuardPlanSchema}, err
	}
	rawInventory, err := json.Marshal(inv)
	if err != nil {
		return hostObservations{}, err
	}
	rawInventory = bytes.ReplaceAll(bytes.ReplaceAll(rawInventory, []byte(`"First":`), []byte(`"first":`)), []byte(`"Last":`), []byte(`"last":`))
	rawCaps, err := json.Marshal(caps)
	if err != nil {
		return hostObservations{}, err
	}
	observed, err := readHostObservationsWithStagedReturn(tenant, map[domain.SnapshotKind]domain.Snapshot{
		domain.SnapshotInventory: {Content: rawInventory}, domain.SnapshotCapabilities: {Content: rawCaps},
	}, true)
	observed.automatic = automatic
	return observed, err
}

func appendOwnedMeshRoute(inv *hostInventory, node *hostNodeCapability, input MeshRouteInput, scope RouteScope,
	witness hostPathWitness, uplink hostEgressCapability, pool domain.LinuxMeshPool, automatic map[RouteScope][]domain.LinuxMeshSlot,
) error {
	failure := func(reason string) error { return mixedPathDiagnostic(scope, reason) }
	local, _ := startPathState(witness.Path.Trace.Forward)
	registered := false
	for _, existing := range inv.Ingress {
		if existing.NodeID != scope.NodeID || existing.NamespaceID != scope.NamespaceID || existing.Interface != local.IngressInterfaceID ||
			!slices.Contains(existing.Sources, witness.Path.IngressSourceRange) {
			continue
		}
		if existing.SubjectID != input.Request.SubjectID {
			return failure("the transit source is already registered to another role")
		}
		registered = true
		break
	}
	if !registered {
		inv.Ingress = append(inv.Ingress, compileIngress{TenantID: input.Request.TenantID, SubjectID: input.Request.SubjectID,
			NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, Interface: local.IngressInterfaceID, Sources: []netip.Prefix{witness.Path.IngressSourceRange}})
	}

	existing, found := scopedHostEgress(node.Egresses, input.EgressID, input.Request.Class.Source.First.BitLen())
	if found {
		if existing.Interface != uplink.Interface || existing.Gateway != uplink.Gateway ||
			existing.RoutingContextID != uplink.RoutingContextID || !reflect.DeepEqual(existing.WireGuard, uplink.WireGuard) {
			return failure("the selected route differs from the leased uplink")
		}
	} else {
		slot, err := freeMeshSlot(pool, node.Egresses)
		if err != nil {
			return failure("the owned namespace has no available route slot")
		}
		uplink.LeaseID = "mesh-slot-" + policyDigest(marshalObservedTopology([]any{scope, slot, input.EgressID}))
		uplink.Mark, uplink.Mask, uplink.Table = slot.Mark, slot.Mask, slot.Table
		uplink.LookupPriority, uplink.TerminalPriority = slot.LookupPriority, slot.TerminalPriority
		node.Egresses = append(node.Egresses, uplink)
		automatic[scope] = append(automatic[scope], slot)
	}
	inv.Witnesses = append(inv.Witnesses, witness)
	return nil
}

func meshSlotForRoute(route domain.LinuxRouteSelection) domain.LinuxMeshSlot {
	return domain.LinuxMeshSlot{Table: route.Table, LookupPriority: route.LookupPriority, TerminalPriority: route.TerminalPriority,
		Mark: route.Mark, Mask: route.Mask}
}

func (plan LinuxStagedPlan) validMeshEgress(version string) bool {
	if plan.RetireMesh {
		return plan.validMeshRetirement(version)
	}
	if plan.Program.MeshRetirementOf != "" {
		return false
	}
	for _, route := range plan.Program.Routes {
		if route.MeshOwned != slices.Contains(plan.MeshEgress, meshSlotForRoute(route)) {
			return false
		}
	}
	if len(plan.MeshEgress) == 0 {
		return true
	}
	if version != MixedRouteReleaseCompilerV3 || len(plan.MeshReturn) == 0 || len(plan.MeshEgress) > domain.MaxLinuxRoutedEgresses {
		return false
	}
	seen := make(map[domain.LinuxMeshSlot]bool, len(plan.MeshEgress))
	for _, slot := range plan.MeshEgress {
		if seen[slot] || !validHostRouteSlots(slot.Mark, slot.Mask, slot.Table, slot.LookupPriority, slot.TerminalPriority) ||
			!slices.ContainsFunc(plan.Program.Routes, func(route domain.LinuxRouteSelection) bool {
				return meshSlotForRoute(route) == slot && route.Source == route.LastSource() && route.Destination == route.LastDestination() && route.DNSSet == ""
			}) {
			return false
		}
		seen[slot] = true
	}
	return true
}

type MeshEgressScope struct {
	Scope RouteScope
	Slots []domain.LinuxMeshSlot
}

// MeshEgressScopes exposes authorized claims for the one-transaction resource
// reservation alongside Work publication. Preview can inspect the same set.
func MeshEgressScopes(raw []byte, tenant, hash string) ([]MeshEgressScope, error) {
	result, _, err := MeshReservationScopes(raw, tenant, hash)
	return result, err
}

type MeshNativeReservation struct {
	Scope              domain.NodeRecoveryScope
	Platform           RoutePlatform
	PFLocal            *domain.OPNsenseMeshLocalBaseline
	PFStagedLocal      *domain.OPNsenseStagedLocalBaseline
	OpenWrtLocal       *domain.SignedOpenWrtRoutedInstallation
	OpenWrtLocalActive *domain.OpenWrtPolicyCandidate
}

// MeshReservationScopes lists Linux pools and enrolled native targets that a
// verified mixed plan must reserve in the Work publication transaction.
func MeshReservationScopes(raw []byte, tenant, hash string) ([]MeshEgressScope, []MeshNativeReservation, error) {
	var header struct {
		SchemaVersion string `json:"schemaVersion"`
	}
	if json.Unmarshal(raw, &header) != nil || header.SchemaVersion != MixedRoutePlanSchemaV3 {
		return nil, nil, nil
	}
	verified, err := verifyMixedRouteArtifactV2(raw, tenant, hash)
	if err != nil {
		return nil, nil, err
	}
	var result []MeshEgressScope
	for _, plan := range verified.Linux {
		if len(plan.MeshEgress) != 0 {
			result = append(result, MeshEgressScope{Scope: plan.scope(), Slots: plan.MeshEgress})
		}
	}
	var native []MeshNativeReservation
	for _, plan := range verified.OPNsense {
		if p := plan.Native.Policy; p != nil && (len(plan.PreparedPaths) != 0 || OPNsensePolicyWithdrawsMesh(*p)) {
			scope := domain.NodeRecoveryScope{TenantID: tenant, NodeID: plan.Native.NodeID, NamespaceID: plan.Native.NamespaceID}
			if domain.EnrolledPolicyTargetResourceID(scope) != "" {
				native = append(native, MeshNativeReservation{Scope: scope, Platform: RoutePlatformOPNsense, PFLocal: p.MeshLocal, PFStagedLocal: p.StagedLocal})
			}
		}
	}
	for _, plan := range verified.OpenWrt {
		if plan.EnrolledExecutionVerified {
			scope := domain.NodeRecoveryScope{TenantID: tenant, NodeID: plan.Model.NodeID, NamespaceID: plan.Model.NamespaceID}
			if domain.EnrolledPolicyTargetResourceID(scope) != "" {
				native = append(native, MeshNativeReservation{
					Scope: scope, Platform: RoutePlatformOpenWrt, OpenWrtLocal: plan.MeshLocalNeutral, OpenWrtLocalActive: plan.MeshLocalActive,
				})
			}
		}
	}
	return result, native, nil
}

func freeMeshSlot(pool domain.LinuxMeshPool, egresses []hostEgressCapability) (domain.LinuxMeshSlot, error) {
	for i := uint32(0); i < pool.Slots; i++ {
		slot, _ := pool.Slot(i)
		if !slices.ContainsFunc(egresses, func(other hostEgressCapability) bool {
			return slot.Table == other.Table || slot.LookupPriority == other.LookupPriority || slot.LookupPriority == other.TerminalPriority ||
				slot.TerminalPriority == other.LookupPriority || slot.TerminalPriority == other.TerminalPriority ||
				(slot.Mark^other.Mark)&slot.Mask&other.Mask == 0
		}) {
			return slot, nil
		}
	}
	return domain.LinuxMeshSlot{}, ErrUnverifiedPath
}

func meshOwnedWitness(input MeshRouteInput, pin MeshPathPin, plan ObservedTopologyPlan, scope RouteScope, index int,
	uplinks []LinuxMeshUplink,
) (hostPathWitness, hostEgressCapability, error) {
	var missing hostPathWitness
	var empty hostEgressCapability
	native := pin.ForwardNative[index]
	selected := slices.IndexFunc(uplinks, func(uplink LinuxMeshUplink) bool {
		return uplink.Interface == native.Egress && (uplink.WireGuard != nil || uplink.ConnectedPrefix.Contains(native.Gateway))
	})
	if selected < 0 {
		return missing, empty, mixedPathDiagnostic(scope, "the observed next hop is outside the owned uplinks")
	}
	wire := uplinks[selected].WireGuard
	witness := nativeMeshWitness(plan.Witness, pin)
	f, r := &witness.Trace.Forward, &witness.Trace.Return
	reply := slices.Index(pin.Return, scope)
	if wire == nil || len(f.States)-1 == index {
		if wire != nil || len(f.States)-1 != index || reply != 0 {
			return missing, empty, mixedPathDiagnostic(scope, "the terminal uplink has no locally proved connected gateway")
		}
		meshExitBoundary(&witness, native, uplinks[selected].ConnectedPrefix)
	} else {
		if reply < 1 {
			return missing, empty, mixedPathDiagnostic(scope, "the transit scope has no proved reply link")
		}
		f.States, f.Selections, witness.ForwardHops = f.States[index:], f.Selections[index:], witness.ForwardHops[index:]
		r.States, r.Selections, witness.ReturnHops = r.States[:reply+1], r.Selections[:reply], witness.ReturnHops[:reply]
	}
	for _, direction := range []*domain.DirectionalPathInput{f, r} {
		direction.StartStateID = direction.States[0].ID
		direction.GoalStateID = direction.States[len(direction.States)-1].ID
	}
	regions := func(trace domain.DirectionalPathInput, class PacketClass) []PathSelectionRegion {
		result := make([]PathSelectionRegion, 0, len(trace.Selections))
		for _, edge := range trace.Selections {
			result = append(result, PathSelectionRegion{Packets: class, Selection: edge})
		}
		return result
	}
	egress := hostEgressCapability{ID: input.EgressID, Interface: native.Egress, Gateway: native.Gateway, State: hostEgressAvailable,
		RoutingContextID: f.States[0].RoutingContextID, WireGuard: wire}
	if wire != nil {
		egress.Family = witness.Trace.Family
	}
	return hostPathWitness{SubjectID: input.Request.SubjectID, EgressID: input.EgressID, NamespaceID: scope.NamespaceID,
		Path: witness, Regions: &PathClassObservations{Forward: regions(*f, input.Request.Class), Return: regions(*r, reverseClass(input.Request.Class))}}, egress, nil
}

func nativeMeshWitness(witness domain.PathWitnessInput, pin MeshPathPin) domain.PathWitnessInput {
	witness.ForwardHops, witness.ReturnHops = slices.Clone(witness.ForwardHops), slices.Clone(witness.ReturnHops)
	nativeMeshDirection(&witness.Trace.Forward, witness.ForwardHops, pin.ForwardNative)
	nativeMeshDirection(&witness.Trace.Return, witness.ReturnHops, pin.ReturnNative)
	return witness
}

func nativeMeshDirection(direction *domain.DirectionalPathInput, hops []domain.PathHopObservation, native []meshNativeHop) {
	direction.States, direction.Selections = slices.Clone(direction.States), slices.Clone(direction.Selections)
	for i, hop := range native {
		direction.States[i].IngressInterfaceID = hop.Ingress
		if i < len(hops) {
			direction.Selections[i].OutgoingInterfaceID = hop.Egress
			hops[i].Selection = direction.Selections[i]
			hops[i].ReceivingInterfaceID = native[i+1].Ingress
		}
	}
}

// The terminal boundary represents the signed local FIB lookup to the
// already-authorized gateway. No managed dependency or reachability beyond
// the selected interface is inferred from this boundary.
func meshExitBoundary(witness *domain.PathWitnessInput, hop meshNativeHop, connected netip.Prefix) {
	f, r := &witness.Trace.Forward, &witness.Trace.Return
	egress, reply := f.States[len(f.States)-1], r.States[0]
	outside, fromOutside := egress, reply
	outside.ID, fromOutside.ID = "mesh-exit", "mesh-exit-reply"
	outside.NodeID, fromOutside.NodeID = "mesh-exit-boundary-"+policyDigest([]byte(egress.ID)), "mesh-exit-boundary-"+policyDigest([]byte(egress.ID))
	outside.IngressInterfaceID, fromOutside.IngressInterfaceID = "boundary", "boundary"
	edge := func(from, to domain.ForwardingState, device string) domain.ForwardingSelection {
		return domain.ForwardingSelection{StateID: from.ID, NextStateID: to.ID, Kind: domain.ForwardSelected,
			RouteID: from.ID + "-route", NextHopID: to.ID + "-hop", OutgoingInterfaceID: device, LinkID: "mesh-exit-link"}
	}
	forward, back := edge(egress, outside, hop.Egress), edge(fromOutside, reply, "boundary")
	f.States, f.Selections = []domain.ForwardingState{egress, outside}, []domain.ForwardingSelection{forward}
	r.States, r.Selections = []domain.ForwardingState{fromOutside, reply}, []domain.ForwardingSelection{back}
	length := witness.PacketContexts[0].Length
	witness.ForwardHops = []domain.PathHopObservation{{Selection: forward, ReceivingInterfaceID: "boundary", Link: domain.PathLinkIP,
		SelectedPrefix: hop.Prefix, ConnectedPrefix: connected, Gateway: hop.Gateway, OutgoingMTU: length, IncomingMTU: length}}
	witness.ReturnHops = []domain.PathHopObservation{{Selection: back, ReceivingInterfaceID: reply.IngressInterfaceID, Link: domain.PathLinkIP,
		SelectedPrefix: witness.IngressSourceRange, ConnectedPrefix: connected, Gateway: hop.Gateway, OutgoingMTU: length, IncomingMTU: length}}
}

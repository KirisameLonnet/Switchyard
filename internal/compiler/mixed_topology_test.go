package compiler

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"switchyard/internal/domain"
)

func TestMixedV3UsesSignedThreeNodePathForRealRelease(t *testing.T) {
	stamp, request, nodes, _ := observedThreeNodeFixture(t, true)
	request.Class.Protocols = []uint16{17}
	request.Class.Ports = &domain.PortRange{First: 4443, Last: 4443}
	proof, err := PlanObservedTopologyPath("authority", stamp, request, nodes)
	if err != nil {
		t.Fatal(err)
	}
	mesh := MeshRouteInput{AuthorityID: "authority", ObservedAt: stamp, EgressID: "mesh-exit", Request: request}
	for _, node := range nodes {
		mesh.Reports = append(mesh.Reports, MeshNativeReports{Signer: node.Signer, AuthorityEpoch: node.Catalog.AuthorityEpoch,
			AuthorityGeneration: node.Catalog.AuthorityGeneration, Observations: node.Catalog.Observations, InterfaceIdentities: node.Catalog.InterfaceIdentities})
	}
	pin, err := bindMeshPath("tenant", mesh)
	if err != nil {
		t.Fatal(err)
	}
	snapshots := meshReleaseFixture(t, mesh, pin, proof)
	inputs := domain.CompilationInputs{TenantID: "tenant", ResourceID: "mesh-policy", Generation: 2, Inventory: snapshots[1], Capabilities: snapshots[2], Sources: snapshots[3]}
	if err := ValidateMixedMeshPreparation(inputs); err != nil {
		t.Fatal("browser prepare rejected the already-owned matching native route", err)
	}
	unchanged, err := PrepareMixedMeshInputs(inputs, mesh, stamp)
	if err != nil || unchanged.Generation != inputs.Generation {
		t.Fatal("an exact prepared path repeated the same registered generation", err)
	}
	mesh.BaseRevision++
	next, err := PrepareMixedMeshInputs(inputs, mesh, stamp)
	if err != nil || next.Generation != inputs.Generation+1 {
		t.Fatal("a new base policy reused the old prepared generation", err)
	}
	nextMesh, err := MixedMeshPublicationInputs("tenant", next.Capabilities, stamp)
	if err != nil || len(nextMesh) != 1 || nextMesh[0].BaseRevision != mesh.BaseRevision {
		t.Fatal("a newly prepared revision did not pin the new base", err)
	}
	if err := ValidateObservations("tenant", MixedRouteReleaseCompilerV3, snapshots); err != nil {
		t.Fatal(err)
	}
	raw, hash, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV3, snapshots)
	if err != nil {
		t.Fatal(err)
	}
	stages, err := StagedRouteReleaseSteps(raw, "tenant", hash)
	if err != nil || len(stages) != 12 {
		t.Fatalf("scheduler could not read the signed path's staged release: %d %v", len(stages), err)
	}
	slot := func(node string, stage domain.NativeStage) int {
		return slices.IndexFunc(stages, func(step StagedRouteStep) bool { return step.Scope.NodeID == node && step.Step.Stage == stage })
	}
	a := slot("a", domain.ActivateIngress)
	b := slot("b", domain.ActivateIngress)
	c := slot("c", domain.ActivateIngress)
	if c < 0 || c >= b || b >= a || slot("a", domain.ProtectIngress) >= c ||
		slot("a", domain.PrepareReturn) >= slot("b", domain.PrepareReturn) ||
		slot("b", domain.PrepareReturn) >= slot("c", domain.PrepareReturn) ||
		slot("c", domain.PrepareReturn) >= c {
		t.Fatal("ingress activation did not wait for protection and the complete return and downstream stages")
	}
	for i, scope := range pin.Forward {
		scoped := StagedRouteScope{RouteScope: scope, Platform: RoutePlatformLinux}
		projection, err := ProjectStagedRouteNodeArtifact(raw, "tenant", scoped, hash)
		if err != nil {
			t.Fatal(err)
		}
		artifact, _, err := VerifyStagedRouteNodeArtifact(projection, "tenant", scoped, domain.PrepareReturn, hash)
		if err != nil || len(artifact.Linux.MeshReturn) != 1 || len(artifact.Linux.MeshReturn[0].Consumers) != 2-i {
			t.Fatalf("node %s could not verify its actual native return route: %v", scope.NodeID, err)
		}
	}
	if _, err := MixedMeshPublicationInputs("tenant", snapshots[2], stamp.Add(3*time.Minute)); err == nil {
		t.Fatal("an expired recorded path was accepted for a new browser change")
	}
	if _, err := StagedRouteReleaseSteps(raw, "tenant", hash); err != nil {
		t.Fatal("a historical release lost proof validity when observations expired", err)
	}
	var release mixedRouteCompilationV2
	if json.Unmarshal(raw, &release) != nil {
		t.Fatal("could not read the released path")
	}
	local := &release.Steps[a]
	local.Prerequisites = slices.DeleteFunc(local.Prerequisites, func(id string) bool { return id == stages[b].Step.ID })
	ir, err := json.Marshal(release.IR)
	if err != nil {
		t.Fatal(err)
	}
	rebound, err := BindNativePlan("tenant", release.Inputs, ir, release.Steps)
	if err != nil {
		t.Fatal(err)
	}
	release.Steps, release.PlanHash = rebound.Steps, rebound.Hash
	altered, err := json.Marshal(release)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := StagedRouteReleaseSteps(altered, "tenant", rebound.Hash); err == nil {
		t.Fatal("a rebound artifact dropped the selected downstream prerequisite")
	}
	if _, _, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV2, snapshots); err == nil {
		t.Fatal("the older compiler accepted versioned mesh observations")
	}
}

func meshReleaseFixture(t *testing.T, input MeshRouteInput, pin MeshPathPin, plan ObservedTopologyPlan) []domain.Snapshot {
	t.Helper()
	chain := func(name string) domain.LinuxRouteChain {
		return domain.LinuxRouteChain{Table: "owned", Chain: name, LeaseID: name, BaseDigest: strings.Repeat("d", 64)}
	}
	original := plan.Witness
	nativeName := func(name string) string {
		if strings.HasPrefix(name, "interface-") {
			return "wg-" + strings.TrimPrefix(name, "interface-")
		}
		return name
	}
	for _, trace := range []*domain.DirectionalPathInput{&original.Trace.Forward, &original.Trace.Return} {
		for i := range trace.States {
			trace.States[i].IngressInterfaceID = nativeName(trace.States[i].IngressInterfaceID)
		}
		for i := range trace.Selections {
			trace.Selections[i].OutgoingInterfaceID = nativeName(trace.Selections[i].OutgoingInterfaceID)
		}
	}
	for _, list := range [][]domain.PathHopObservation{original.ForwardHops, original.ReturnHops} {
		for i := range list {
			list[i].Selection.OutgoingInterfaceID = nativeName(list[i].Selection.OutgoingInterfaceID)
			list[i].ReceivingInterfaceID = nativeName(list[i].ReceivingInterfaceID)
		}
	}
	peer := func(index int, hop domain.PathHopObservation, outbound bool) domain.LinuxWireGuardPeer {
		device, allowed, mtu, peerDevice := hop.ReceivingInterfaceID, hop.PeerInboundAllowed, hop.IncomingMTU, hop.Selection.OutgoingInterfaceID
		peerIndex := index - 1
		if outbound {
			device, allowed, mtu, peerDevice, peerIndex = hop.Selection.OutgoingInterfaceID, hop.PeerOutboundAllowed, hop.OutgoingMTU, hop.ReceivingInterfaceID, index+1
		}
		letter, other := pin.Forward[index].NodeID, pin.Forward[peerIndex].NodeID
		if device == "wg-b2" {
			letter = "d"
		}
		if peerDevice == "wg-b2" {
			other = "d"
		}
		return domain.LinuxWireGuardPeer{Interface: device, LocalKeyDigest: strings.Repeat(letter, 64), PeerKeyDigest: strings.Repeat(other, 64),
			Endpoint: netip.MustParseAddrPort("198.18.1.1:51821"), MTU: mtu, AllowedIPs: allowed}
	}
	caps := hostCapabilities{SchemaVersion: LinuxWireGuardCapabilitiesSchema}
	inv := hostInventory{SchemaVersion: LinuxWireGuardInventorySchema, Complete: true}
	for i, scope := range pin.Forward {
		if i == len(pin.Forward)-1 && pin.Terminal == RoutePlatformOpenWrt || i == 0 && pin.hasPFOrigin() {
			continue
		}
		next := pin.ForwardNative[i]
		witness := original
		f, r := &witness.Trace.Forward, &witness.Trace.Return
		lease := hostEgressCapability{ID: input.EgressID, LeaseID: "egress-lease", Interface: next.Egress,
			RoutingContextID: f.States[i].RoutingContextID, Gateway: next.Gateway,
			Mark: 82, Mask: 255, Table: 99, LookupPriority: 1100, TerminalPriority: 1101, State: hostEgressAvailable}
		if i < len(pin.Forward)-1 {
			f.States, f.Selections, witness.ForwardHops = f.States[i:], f.Selections[i:], witness.ForwardHops[i:]
			r.States, r.Selections, witness.ReturnHops = r.States[:len(r.States)-i], r.Selections[:len(r.Selections)-i], witness.ReturnHops[:len(r.Selections)-i]
			hop := witness.ForwardHops[0]
			lease.Family = domain.PathIPv4
			lease.WireGuard = &domain.LinuxWireGuardPath{Local: peer(i, hop, true), Remote: peer(i+1, hop, false), RouteProtocol: "static"}
		} else {
			connected := netip.MustParsePrefix("203.0.113.0/24")
			fStart, rGoal := f.States[i], r.States[0]
			fGoal, rStart := fStart, rGoal
			fGoal.ID, fGoal.NodeID, fGoal.IngressInterfaceID = "external", "outside", "eth0"
			rStart.ID, rStart.NodeID, rStart.IngressInterfaceID = "external-reply", "outside", "eth0"
			fEdge, rEdge := selectedHop(fStart.ID, fGoal.ID), selectedHop(rStart.ID, rGoal.ID)
			fEdge.OutgoingInterfaceID, rEdge.OutgoingInterfaceID = next.Egress, "eth0"
			f.States, f.Selections = []domain.ForwardingState{fStart, fGoal}, []domain.ForwardingSelection{fEdge}
			r.States, r.Selections = []domain.ForwardingState{rStart, rGoal}, []domain.ForwardingSelection{rEdge}
			witness.ForwardHops = []domain.PathHopObservation{{Selection: fEdge, ReceivingInterfaceID: "eth0", Link: domain.PathLinkIP,
				SelectedPrefix: next.Prefix, Gateway: next.Gateway, ConnectedPrefix: connected, OutgoingMTU: 1500, IncomingMTU: 1500}}
			witness.ReturnHops = []domain.PathHopObservation{{Selection: rEdge, ReceivingInterfaceID: rGoal.IngressInterfaceID, Link: domain.PathLinkIP,
				SelectedPrefix: original.IngressSourceRange, Gateway: next.Gateway, ConnectedPrefix: connected, OutgoingMTU: 1500, IncomingMTU: 1500}}
		}
		for _, trace := range []*domain.DirectionalPathInput{f, r} {
			trace.StartStateID, trace.GoalStateID = trace.States[0].ID, trace.States[len(trace.States)-1].ID
		}
		regions := func(trace domain.DirectionalPathInput, packets PacketClass) []PathSelectionRegion {
			out := make([]PathSelectionRegion, len(trace.Selections))
			for j, edge := range trace.Selections {
				out[j] = PathSelectionRegion{Packets: packets, Selection: edge}
			}
			return out
		}
		inv.Ingress = append(inv.Ingress, compileIngress{TenantID: "tenant", SubjectID: input.Request.SubjectID,
			NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, Interface: next.Ingress, Sources: []netip.Prefix{original.IngressSourceRange}})
		inv.Witnesses = append(inv.Witnesses, hostPathWitness{SubjectID: input.Request.SubjectID, EgressID: input.EgressID,
			NamespaceID: scope.NamespaceID, Path: witness, Regions: &PathClassObservations{Forward: regions(*f, input.Request.Class), Return: regions(*r, reverseClass(input.Request.Class))}})
		caps.Nodes = append(caps.Nodes, hostNodeCapability{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, OwnerTenant: "tenant", NFTVersion: "1.1.6",
			Prerouting: chain("pre"), Forwarding: chain("fwd"), Egresses: []hostEgressCapability{lease}})
	}
	encode := func(v any) json.RawMessage {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	prepared := bytes.ReplaceAll(bytes.ReplaceAll(encode(inv), []byte(`"First":`), []byte(`"first":`)), []byte(`"Last":`), []byte(`"last":`))
	snapshots := []domain.Snapshot{
		{Kind: domain.SnapshotIntent, Content: []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[{"id":"via-c","order":10,"match":{"sources":["192.0.2.42/32"],"destinations":["203.0.113.80/32"],"protocols":[17],"destinationPorts":[{"first":4443,"last":4443}]},"action":{"kind":"route","egress":"mesh-exit"}}]}`)},
		{Kind: domain.SnapshotInventory, Content: encode(struct {
			Schema string          `json:"schemaVersion"`
			Linux  json.RawMessage `json:"linux"`
		}{MixedRouteInventorySchemaV2, prepared})},
		{Kind: domain.SnapshotCapabilities, Content: encode(mixedMeshCapabilities{mixedCapabilityObservation: mixedCapabilityObservation{
			mixedObservation: mixedObservation{SchemaVersion: MixedRouteCapabilitiesSchemaV3, Linux: encode(caps)}}, Mesh: []MeshRouteInput{input}})},
		{Kind: domain.SnapshotSources, Content: []byte(`{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"tenant","sources":[]}`)},
	}
	for i := range snapshots {
		snapshots[i].Version, snapshots[i].Digest = "mesh-1", policyDigest(snapshots[i].Content)
	}
	return snapshots
}

func TestInitialMeshPreparationUsesSignedNodeCapacity(t *testing.T) {
	stamp, request, nodes, _ := observedThreeNodeFixture(t, true)
	request.Class.Protocols = []uint16{17}
	request.Class.Ports = &domain.PortRange{First: 4443, Last: 4443}
	mesh := MeshRouteInput{AuthorityID: "authority", ObservedAt: stamp, EgressID: "mesh-exit", Request: request}
	reports := func(nodes []WireGuardTopologyNode) []MeshNativeReports {
		var out []MeshNativeReports
		for _, node := range nodes {
			out = append(out, MeshNativeReports{Signer: node.Signer, AuthorityEpoch: node.Catalog.AuthorityEpoch,
				AuthorityGeneration: node.Catalog.AuthorityGeneration, Observations: node.Catalog.Observations, InterfaceIdentities: node.Catalog.InterfaceIdentities})
		}
		return out
	}
	mesh.Reports = reports(nodes)
	plan, err := rederiveMeshPath(mesh)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := pinObservedMeshPath(mesh, plan)
	if err != nil {
		t.Fatal(err)
	}
	fixture := meshReleaseFixture(t, mesh, pin, plan)
	var caps mixedMeshCapabilities
	var hosts hostCapabilities
	if json.Unmarshal(fixture[2].Content, &caps) != nil || json.Unmarshal(caps.Linux, &hosts) != nil {
		t.Fatal("could not read native lease fixture")
	}
	if _, err := PrepareInitialMixedMeshInputs("tenant", "mesh-policy", mesh, stamp); err == nil {
		t.Fatal("path reports without native capacity created a deployment")
	}
	for i, node := range nodes {
		host := hosts.Nodes[slices.IndexFunc(hosts.Nodes, func(host hostNodeCapability) bool { return host.NodeID == node.Signer.Scope.NodeID })]
		lease := host.Egresses[0]
		uplink := domain.LinuxMeshUplink{Interface: lease.Interface, WireGuard: lease.WireGuard}
		if lease.WireGuard == nil {
			uplink.ConnectedPrefix = netip.MustParsePrefix("203.0.113.0/24")
		}
		o := node.Catalog.Observations[0].LastObservation.Observation
		o.Snapshot.LinuxMesh = &domain.InventoryLinuxMeshCapacity{
			Pool: domain.LinuxMeshPool{TableFirst: 50000, PriorityFirst: 10000, MarkMask: 0xf00, Slots: 8}, Uplinks: []domain.LinuxMeshUplink{uplink},
			NFTVersion: host.NFTVersion, Prerouting: host.Prerouting, Forwarding: host.Forwarding,
		}
		nodes[i] = confirmTopologyFixture(t, stamp, node, o)
	}
	mesh.Reports = reports(nodes)
	inputs, err := PrepareInitialMixedMeshInputs("tenant", "mesh-policy", mesh, stamp)
	if err != nil || inputs.Generation != 1 {
		t.Fatal("no initial browser input generation", err)
	}
	if err := ValidateMixedMeshPreparation(inputs); err != nil {
		t.Fatal("initial path could not be prepared", err)
	}
	raw, hash, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV3,
		[]domain.Snapshot{fixture[0], inputs.Inventory, inputs.Capabilities, inputs.Sources})
	if err != nil {
		t.Fatal("initial browser inputs failed to compile", err)
	}
	owned, err := MeshEgressScopes(raw, "tenant", hash)
	if err != nil || len(owned) != len(nodes) {
		t.Fatal("did not allocate one scope per node", owned, err)
	}
	o := nodes[1].Catalog.Observations[0].LastObservation.Observation
	newCapacity := *o.Snapshot.LinuxMesh
	newCapacity.Pool.TableFirst++
	o.Snapshot.LinuxMesh = &newCapacity
	nodes[1] = confirmTopologyFixture(t, stamp, nodes[1], o)
	if SameMeshPathOnCurrentReports(mesh, reports(nodes), stamp) {
		t.Fatal("a moved native reservation was accepted for the earlier plan")
	}
}

func TestMeshAllocationNeedsNoPerHostPreparation(t *testing.T) {
	stamp, request, nodes, _ := observedThreeNodeFixture(t, true)
	request.Class.Protocols = []uint16{17}
	request.Class.Ports = &domain.PortRange{First: 4443, Last: 4443}
	mesh := MeshRouteInput{AuthorityID: "authority", ObservedAt: stamp, EgressID: "mesh-exit", Request: request}
	for _, node := range nodes {
		mesh.Reports = append(mesh.Reports, MeshNativeReports{Signer: node.Signer, AuthorityEpoch: node.Catalog.AuthorityEpoch,
			AuthorityGeneration: node.Catalog.AuthorityGeneration, Observations: node.Catalog.Observations, InterfaceIdentities: node.Catalog.InterfaceIdentities})
	}
	pin, err := bindMeshPath("tenant", mesh)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := rederiveMeshPath(mesh)
	if err != nil {
		t.Fatal(err)
	}
	reports := slices.Clone(mesh.Reports)
	slices.Reverse(reports)
	if !SameMeshPathOnCurrentReports(mesh, reports, stamp.Add(time.Second)) ||
		SameMeshPathOnCurrentReports(mesh, reports, pin.VerifiedUntil) ||
		SameMeshPathOnCurrentReports(mesh, reports[:2], stamp.Add(time.Second)) {
		t.Fatal("a fresh report must prove the same full path without extending the frozen deadline")
	}
	base := meshReleaseFixture(t, mesh, pin, plan)
	capabilities, err := decodeMixedMeshCapabilities(base[2])
	if err != nil {
		t.Fatal(err)
	}
	var cap hostCapabilities
	if err := json.Unmarshal(capabilities.Linux, &cap); err != nil {
		t.Fatal(err)
	}
	for i := range cap.Nodes {
		node := &cap.Nodes[i]
		egress := node.Egresses[0]
		uplink := LinuxMeshUplink{Interface: egress.Interface, WireGuard: egress.WireGuard}
		uplinks := []LinuxMeshUplink{uplink}
		if uplink.WireGuard == nil {
			uplinks = []LinuxMeshUplink{
				{Interface: uplink.Interface, ConnectedPrefix: netip.MustParsePrefix("2001:db8::/64")},
				{Interface: uplink.Interface, ConnectedPrefix: netip.MustParsePrefix("203.0.113.0/24")},
			}
		}
		capabilities.MeshPools = append(capabilities.MeshPools, LinuxMeshAllocation{Scope: RouteScope{node.NodeID, node.NamespaceID},
			Pool: domain.LinuxMeshPool{TableFirst: 50000, PriorityFirst: 10000, MarkMask: 0xf00, Slots: 8}, Uplinks: uplinks})
		node.Egresses = []hostEgressCapability{}
	}
	for _, pool := range capabilities.MeshPools {
		if len(pool.Uplinks) != 2 {
			continue
		}
		pool.Uplinks = append(slices.Clone(pool.Uplinks), LinuxMeshUplink{Interface: pool.Uplinks[0].Interface, ConnectedPrefix: netip.MustParsePrefix("2001:db8:1::/64")})
		if _, err := meshAllocators("tenant", cap, []LinuxMeshAllocation{pool}); err == nil {
			t.Fatal("two connected prefixes for the same family and uplink must be rejected")
		}
	}
	encode := func(v any) json.RawMessage {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	capabilities.Linux = encode(cap)
	capabilities.Mesh = nil
	origin := pin.Forward[0]
	resolver := domain.DNSResolverScope{Node: domain.NodeRecoveryScope{TenantID: "tenant", NodeID: origin.NodeID, NamespaceID: origin.NamespaceID},
		IngressPointID: "native", ResolverID: "mesh-dns", Generation: 1}
	capabilities.LinuxDNSResolvers = []domain.LinuxMeshDNSResolver{{Scope: resolver, IngressDevice: pin.ForwardNative[0].Ingress, TimeoutSeconds: 90}}
	base[2].Content = encode(capabilities)
	base[2].Digest = policyDigest(base[2].Content)
	base[1].Content = encode(struct {
		SchemaVersion string          `json:"schemaVersion"`
		Linux         json.RawMessage `json:"linux"`
	}{MixedRouteInventorySchemaV2, encode(hostInventory{SchemaVersion: LinuxWireGuardInventorySchema, Complete: true,
		Ingress: []compileIngress{}, Witnesses: []hostPathWitness{}})})
	base[1].Digest = policyDigest(base[1].Content)
	if err := ValidateObservations("tenant", MixedRouteReleaseCompilerV3, base); err != nil {
		t.Fatal("bootstrapping the owned pool with no prepared host pairs failed", err)
	}
	unusedNode, unusedPool := cap.Nodes[0], capabilities.MeshPools[0]
	unusedNode.NodeID, unusedPool.Scope.NodeID = "unused-linux", "unused-linux"
	unused, err := populateOwnedMeshRoutes("tenant",
		encode(hostInventory{SchemaVersion: LinuxWireGuardInventorySchema, Complete: true,
			Ingress: []compileIngress{}, Witnesses: []hostPathWitness{}}),
		encode(hostCapabilities{SchemaVersion: LinuxWireGuardCapabilitiesSchema, Nodes: []hostNodeCapability{unusedNode}}),
		[]MeshRouteInput{mesh}, []MeshPathPin{pin}, []LinuxMeshAllocation{unusedPool})
	if err != nil || len(unused.leases) != 1 || len(unused.automatic) != 0 {
		t.Fatalf("an unused Linux pool must not require a witness: %v", err)
	}
	registered := domain.CompilationInputs{TenantID: "tenant", ResourceID: "mesh-policy", Generation: 1, Inventory: base[1], Capabilities: base[2], Sources: base[3]}
	prepared, err := PrepareMixedMeshInputs(registered, mesh, stamp)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateMixedMeshPreparation(prepared); err != nil {
		t.Fatal("auto preparation did not derive usable native host pairs", err)
	}
	base[2] = prepared.Capabilities
	artifact, hash, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV3, base)
	if err != nil {
		t.Fatal(err)
	}
	scopes, err := MeshEgressScopes(artifact, "tenant", hash)
	if err != nil || len(scopes) != 3 {
		t.Fatal("the reviewed plan did not reserve all of its three scoped resources", err)
	}
	for _, scope := range scopes {
		if len(scope.Slots) != 1 || scope.Slots[0].Table != 50000 || scope.Slots[0].Mark != 0x100 {
			t.Fatal("the plan did not deterministically allocate from the owned pool")
		}
	}
	matcher, err := NewDNSDomainMatcher(domain.DNSDomainGroup{
		Version: domain.DNSGroupVersion{TenantID: "tenant", LibraryID: "library", GroupID: "web", Revision: 1},
		Include: []domain.DNSDomainPattern{{Kind: domain.DNSSuffix, Name: "example.test"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	group := matcher.Group()
	dns := bytes.Replace(base[0].Content, []byte(`"match":{`), append([]byte(`"match":{"destinationDomainGroups":[`), append(encode(group.Version), []byte(`],`)...)...), 1)
	refs, pf, err := MeshDNSPublicationReferences(prepared, dns, 0)
	if err != nil || len(pf) != 0 || !slices.Equal(refs, []domain.DNSGroupVersion{group.Version}) {
		t.Fatalf("candidate did not select its exact domain group: %v %v", refs, err)
	}
	t.Run("Linux mesh requires its resolver", func(t *testing.T) {
		withoutResolver := prepared
		capabilities, err := decodeMixedMeshCapabilities(prepared.Capabilities)
		if err != nil {
			t.Fatal(err)
		}
		capabilities.LinuxDNSResolvers = nil
		withoutResolver.Capabilities.Content = encode(capabilities)
		withoutResolver.Capabilities.Digest = policyDigest(withoutResolver.Capabilities.Content)
		_, _, err = MeshDNSPublicationReferences(withoutResolver, dns, 0)
		if diagnostic, ok := err.(CompileDiagnostic); !ok || diagnostic.Details != "no Linux mesh resolver is registered" {
			t.Fatalf("Linux publication without a resolver: %v", err)
		}
	})
	dnsSnapshots := slices.Clone(base)
	dnsSnapshots[0].Content, dnsSnapshots[0].Digest = dns, policyDigest(dns)
	diff, err := DiffInstalledDNSIntent("tenant", dnsSnapshots[0], base[0])
	if err != nil || !diff.DNSDependent || len(diff.Rules) != 1 || !slices.Contains(diff.Rules[0].Fields, "match.destinationDomainGroups") {
		t.Fatalf("the published Linux DNS rule could not be compared with its edited version: %v %v", diff, err)
	}
	if _, _, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV3, dnsSnapshots); err == nil {
		t.Fatal("a DNS predicate with no frozen group compiled")
	}
	frozen, err := WithLinuxMeshDNSGroups(prepared, []domain.DNSDomainGroup{group})
	if err != nil || frozen.Generation != prepared.Generation+1 {
		t.Fatalf("freeze authorized DNS group: %v", err)
	}
	dnsSnapshots[2] = frozen.Capabilities
	dnsArtifact, dnsHash, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV3, dnsSnapshots)
	if err != nil || dnsHash == hash {
		t.Fatalf("the verified route did not bind the DNS predicate: %v", err)
	}
	for hop, scope := range pin.Forward {
		local := StagedRouteScope{RouteScope: scope, Platform: RoutePlatformLinux}
		projection, err := ProjectStagedRouteNodeArtifact(dnsArtifact, "tenant", local, dnsHash)
		if err != nil {
			t.Fatal(err)
		}
		stage, _, err := VerifyStagedRouteNodeArtifact(projection, "tenant", local, domain.ActivateIngress, dnsHash)
		if err != nil || stage.Linux == nil || (stage.Linux.DNS != nil) != (hop == 0) ||
			(stage.Linux.EffectiveProgram().Routes[0].DNSSet != "") != (hop == 0) {
			t.Fatalf("the DNS predicate must run exactly at the proven origin, hop %d: %v", hop, err)
		}
	}
	if refs, pf, err := MeshDNSPublicationReferences(frozen, base[0].Content, 1); err != nil || len(refs)+len(pf) != 0 {
		t.Fatalf("withdrawal retained domain group references: %v %v", refs, err)
	}
	nextDNS := mesh
	nextDNS.BaseRevision = 1
	refreshed, err := PrepareMixedMeshInputs(frozen, nextDNS, stamp)
	if err != nil {
		t.Fatal(err)
	}
	dnsSnapshots[2] = refreshed.Capabilities
	successorArtifact, successorHash, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV3, dnsSnapshots)
	if err != nil {
		t.Fatal(err)
	}
	stagedOrigin := StagedRouteScope{RouteScope: pin.Forward[0], Platform: RoutePlatformLinux}
	staged := func(artifact []byte, hash string) LinuxStagedPlan {
		t.Helper()
		projection, err := ProjectStagedRouteNodeArtifact(artifact, "tenant", stagedOrigin, hash)
		if err != nil {
			t.Fatal(err)
		}
		stage, _, err := VerifyStagedRouteNodeArtifact(projection, "tenant", stagedOrigin, domain.ActivateIngress, hash)
		if err != nil || stage.Linux == nil {
			t.Fatalf("verify origin: %v", err)
		}
		return *stage.Linux
	}
	priorPlan, nextPlan := staged(dnsArtifact, dnsHash), staged(successorArtifact, successorHash)
	if nextPlan.DNS == nil || priorPlan.DNS.Scope.Generation+1 != nextPlan.DNS.Scope.Generation ||
		priorPlan.EffectiveProgram().Routes[0].DNSSet == nextPlan.EffectiveProgram().Routes[0].DNSSet {
		t.Fatal("the successor reused the prior resolver generation or set")
	}
	next := mesh
	next.BaseRevision++
	next.Request.Class.Ports = &domain.PortRange{First: 4444, Last: 4444}
	reprepared, err := PrepareMixedMeshInputs(prepared, next, stamp)
	if err != nil {
		t.Fatal(err)
	}
	_, pins, err := readMixedMeshCapabilities(reprepared.Capabilities)
	if err != nil || len(pins) != 1 || pins[0].BaseRevision != next.BaseRevision || pins[0].Request.Class.Ports.First != 4444 {
		t.Fatal("a pin from the earlier publication survived preparation of a new revision")
	}
}

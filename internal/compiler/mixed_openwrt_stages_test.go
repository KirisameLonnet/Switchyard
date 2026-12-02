package compiler

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestMixedV3BindsOpenWrtTerminalToPreparedNativePolicy(t *testing.T) {
	stamp, request, nodes, _ := observedThreeNodeFixture(t, true)
	request.Class.Protocols = []uint16{17}
	request.Class.Ports = &domain.PortRange{First: 4443, Last: 4443}
	observation := nodes[2].Catalog.Observations[0].LastObservation.Observation
	observation.Source.Kind = domain.InventoryOpenWrtNetifd
	for i := range observation.Snapshot.Forwarding {
		row := &observation.Snapshot.Forwarding[i]
		row.Model = domain.InventoryForwardingOpenWrtTerminalModel
		if row.Source == request.Class.Source.First {
			row.Table, row.Prefix = 10001, netip.MustParsePrefix("0.0.0.0/0")
		}
	}
	nodes[2] = confirmTopologyFixture(t, stamp, nodes[2], observation)
	mesh := MeshRouteInput{AuthorityID: "authority", ObservedAt: stamp, EgressID: "mesh-exit", Request: request}
	for _, node := range nodes {
		mesh.Reports = append(mesh.Reports, MeshNativeReports{Signer: node.Signer, AuthorityEpoch: node.Catalog.AuthorityEpoch,
			AuthorityGeneration: node.Catalog.AuthorityGeneration, Observations: node.Catalog.Observations, InterfaceIdentities: node.Catalog.InterfaceIdentities})
	}
	proof, err := rederiveMeshPath(mesh)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := pinObservedMeshPath(mesh, proof)
	if err != nil || pin.Terminal != RoutePlatformOpenWrt {
		t.Fatalf("the terminal did not retain its native platform: %+v %v", pin, err)
	}
	snapshots := meshReleaseFixture(t, mesh, pin, proof)
	analysis, err := AnalyzeIntentSnapshot("tenant", snapshots[0])
	if err != nil {
		t.Fatal(err)
	}
	openWrt := openWrtTerminalFixture(t, pin, analysis.Resolved.Policy)
	capabilities, err := decodeMixedMeshCapabilities(snapshots[2])
	if err != nil {
		t.Fatal(err)
	}
	capabilities.OpenWrt = []OpenWrtPolicyCapabilities{openWrt}
	writeCaps := func() {
		t.Helper()
		raw, err := json.Marshal(capabilities)
		if err != nil {
			t.Fatal(err)
		}
		snapshots[2].Content, snapshots[2].Digest = raw, policyDigest(raw)
	}
	writeCaps()
	inputs := domain.CompilationInputs{TenantID: "tenant", ResourceID: "mesh-policy", Generation: 1,
		Inventory: snapshots[1], Capabilities: snapshots[2], Sources: snapshots[3]}
	mesh.OpenWrt = &openWrt
	attached, err := PrepareMixedMeshInputs(inputs, mesh, stamp)
	if err != nil || ValidateMixedMeshPreparation(attached) != nil {
		t.Fatalf("the browser preparation did not accept the matching OpenWrt terminal: %v", err)
	}
	raw, hash, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV3, snapshots)
	if err != nil {
		t.Fatal(err)
	}
	steps, err := StagedRouteReleaseSteps(raw, "tenant", hash)
	if err != nil {
		t.Fatal(err)
	}
	slot := func(node string, stage domain.NativeStage) int {
		return slices.IndexFunc(steps, func(step StagedRouteStep) bool { return step.Scope.NodeID == node && step.Step.Stage == stage })
	}
	a, b, c := slot("a", domain.ActivateIngress), slot("b", domain.ActivateIngress), slot("c", domain.ActivateIngress)
	if c < 0 || c >= b || b >= a || slot("b", domain.ProtectIngress) < 0 || slot("b", domain.ProtectIngress) >= c {
		t.Fatalf("unexpected dependency order a=%d b=%d c=%d", a, b, c)
	}
	projection, err := ProjectStagedRouteNodeArtifact(raw, "tenant", steps[c].Scope, hash)
	if err != nil {
		t.Fatal(err)
	}
	native, operation, err := VerifyStagedRouteNodeArtifact(projection, "tenant", steps[c].Scope, domain.ActivateIngress, hash)
	if err != nil || native.OpenWrt == nil || native.Linux != nil || native.OPNsense != nil || len(operation.Prerequisites) < 4 {
		t.Fatalf("wrong scoped OpenWrt activation: %+v %v", operation, err)
	}
	flow := domain.Flow{Source: pin.Source, Destination: pin.Destination, Protocol: new(uint8(17)), DestinationPort: new(uint16(4443))}
	trace, err := ExplainCompiledTraffic(raw, "tenant", hash, CompiledPacket{NodeID: "c", NamespaceID: "root",
		SubjectID: pin.SubjectID, Interface: openWrt.Model.Sources[0].Interface, Flow: flow})
	if err != nil || trace.Route == nil || trace.Route.Egress != openWrt.Model.Egresses[0].Interface {
		t.Fatalf("the OpenWrt terminal trace differs from the frozen artifact: %+v %v", trace, err)
	}
	capabilities.OpenWrt[0].Preparation.RoutingDigest = strings.Repeat("f", 64)
	writeCaps()
	if _, _, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV3, snapshots); err == nil {
		t.Fatal("a different OpenWrt native preparation reached publication")
	}
}

func openWrtTerminalFixture(t *testing.T, pin MeshPathPin, policy domain.Policy) OpenWrtPolicyCapabilities {
	t.Helper()
	fwd, reply := pin.ForwardNative[len(pin.ForwardNative)-1], pin.ReturnNative[0]
	lease := domain.OpenWrtForwardLease{LeaseID: "roles", NetworkInterface: fwd.Ingress}
	model := OpenWrtPolicyModel{NodeID: "c", NamespaceID: "root", OwnerTenant: "tenant", Distribution: "ImmortalWrt",
		SystemVersion: "24.10.4", Target: "x86/64", NFTVersion: "1.1.1", Lease: lease,
		ForwardingBaseDigest: strings.Repeat("a", 64), ClassifierBaseDigest: strings.Repeat("b", 64),
		Sources: []domain.LinuxForwardBlock{{SubjectID: pin.SubjectID, Interface: fwd.Ingress, Source: netip.PrefixFrom(pin.Source, 32)}},
		Egresses: []OpenWrtPolicyEgress{{ID: pin.EgressID, LeaseID: "exit", Interface: fwd.Egress, Gateway: fwd.Gateway,
			Mark: 0x10000, Mask: 0xff0000, Table: 10001, LookupPriority: 80, TerminalPriority: 81, MaxPacketBytes: 1380}}}
	program, err := CompileOpenWrtPolicyProgram("tenant", policy, model)
	if err != nil || len(program.Routing.Routes) != 1 {
		t.Fatalf("fixture does not prepare one policy class: %v", err)
	}
	fragment, err := RenderOpenWrtPolicy(program)
	if err != nil {
		t.Fatal(err)
	}
	original := []byte("chain swy_roles {}\nchain swy_roles_cls {}\n")
	prepared := domain.OpenWrtPolicyPreparation{SchemaVersion: "switchyard.openwrt-policy-preparation.v2", OriginalDefinitions: original,
		PriorForwardDigest: strings.Repeat("c", 64), PriorClassifierDigest: strings.Repeat("d", 64),
		Expected: domain.OpenWrtForwardBlockPrior{L3Device: fwd.Ingress, NetworkDigest: strings.Repeat("e", 64), FirewallDigest: strings.Repeat("f", 64),
			DefinitionsDigest: policyDigest(original), JumpDigest: strings.Repeat("1", 64), ActiveChainDigest: model.ForwardingBaseDigest},
		ClassifierJumpDigest: strings.Repeat("2", 64), ClassifierDigest: model.ClassifierBaseDigest, RoutingDigest: pin.TerminalProof,
		CandidateDefinitionsDigest: policyDigest(fragment), CandidateFW4Digest: strings.Repeat("4", 64),
		Candidate: domain.OpenWrtPolicyCandidate{NamespaceDevice: 4, NamespaceInode: 4026531840, Program: program,
			Paths: []domain.OpenWrtPolicyRouteLease{{IngressNetwork: fwd.Ingress, Path: domain.OpenWrtNativeRouteLease{
				Forward: lease, EgressNetwork: fwd.Egress, IPv4: &domain.OpenWrtPathSections{Lookup: "lookup", Terminal: "terminal", Route: "route"},
				Reply: &domain.OpenWrtReplyPrefixes{IPv4: reply.Prefix}, Native: domain.NativeRouteLease{
					Device: 4, Inode: 4026531840, Ingress: fwd.Ingress, Egress: fwd.Egress, Mark: 0x10000, Mask: 0xff0000,
					Table: 10001, LookupPriority: 80, TerminalPriority: 81,
					Packets: []domain.NativeRoutePacket{{Source: pin.Source, Destination: pin.Destination, Gateway: fwd.Gateway}},
				},
			}}},
		},
	}
	return OpenWrtPolicyCapabilities{SchemaVersion: OpenWrtPolicyCapabilitiesSchema, Model: model, Preparation: prepared, EnrolledExecutionVerified: true}
}

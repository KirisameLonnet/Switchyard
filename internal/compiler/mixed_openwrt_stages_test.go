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
	testMixedV3BindsOpenWrtTerminal(t, false, false, false)
}

func TestMixedV3BindsThreeNativePlatformsInOnePublication(t *testing.T) {
	testMixedV3BindsOpenWrtTerminal(t, true, false, false)
}

func TestMixedV3BindsPreparedPFOriginInOnePublication(t *testing.T) {
	testMixedV3BindsOpenWrtTerminal(t, true, true, false)
}

func TestMixedV3BindsPreparedPFWithScopedDevicePolicySubject(t *testing.T) {
	testMixedV3BindsOpenWrtTerminal(t, true, true, true)
}

func testMixedV3BindsOpenWrtTerminal(t *testing.T, pfOrigin, proposedPF, scopedSubject bool) {
	t.Helper()
	stamp, request, nodes, _ := observedThreeNodeFixture(t, true)
	request.Class.Protocols = []uint16{17}
	request.Class.Ports = &domain.PortRange{First: 4443, Last: 4443}
	var prepared OPNsensePolicyCapabilities
	var originPoint string
	if pfOrigin {
		o := nodes[0].Catalog.Observations[0].LastObservation.Observation
		o.Source.Kind = domain.InventoryOPNsenseConfigd
		client := &o.Snapshot.Clients.Clients[0]
		client.CandidateID = domain.InventoryClientFingerprint(o.Scope, o.Source, *client)
		request.SourceCandidateID = client.CandidateID
		gateway := domain.OPNsenseGateway{Name: "WG_RELAY", InterfaceKey: "opt1", Device: "wg-a", NextHop: netip.MustParseAddr("198.18.0.2")}
		rule := domain.OPNsenseFilterRule{UUID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", Lease: "company", ModelDigest: strings.Repeat("a", 64),
			Family: "inet", InterfaceKey: "lan", Device: "lan", Sequence: 10, Protocol: "udp", Source: request.Class.Source.First,
			Destination: request.Class.Destination.First, DestinationPort: 4443, CurrentGateway: gateway, TargetGateway: gateway}
		facts := domain.InventoryOPNsensePath{Rule: domain.OPNsenseRuleEvidence{SchemaVersion: domain.OPNsenseRuleEvidenceSchema,
			SystemVersion: domain.OPNsenseScopedRuleVersion, Rule: rule, PFRulePosition: 10, PFRuleDigest: strings.Repeat("b", 64), PFRulesDigest: strings.Repeat("c", 64)},
			NextHop: domain.OPNsenseReturnRoute{SchemaVersion: domain.OPNsenseReturnRouteSchema, Destination: gateway.NextHop, Device: gateway.Device,
				Prefix: netip.MustParsePrefix("198.18.0.0/30")},
			Return: domain.OPNsenseReturnRoute{SchemaVersion: domain.OPNsenseReturnRouteSchema, Destination: rule.Source, Device: rule.Device,
				Prefix: netip.MustParsePrefix("192.0.2.0/24")}}
		var proposal domain.InventoryOPNsensePreparedPath
		if proposedPF {
			native := request
			if scopedSubject {
				originPoint = o.Scope.IngressPointID
				native.SubjectID = domain.RoleBindingResourceID(domain.RoleBindingSubject{
					TenantID: request.TenantID, NodeID: o.Scope.NodeID, IngressPointID: originPoint, SubjectID: request.SubjectID,
				})
			}
			p, path := preparedPFMeshFixture(t, native, gateway, facts)
			prepared, proposal = p, path
		}
		for i := range o.Snapshot.Forwarding {
			row := &o.Snapshot.Forwarding[i]
			row.Model, row.OPNsense, row.Table, row.NativeSHA256 = domain.InventoryForwardingOPNsenseOriginModel, facts, 0, facts.Digest()
			if proposedPF {
				row.Model, row.OPNsense, row.PreparedOPNsense, row.NativeSHA256 =
					domain.InventoryForwardingOPNsensePreparedModel, domain.InventoryOPNsensePath{}, proposal, proposal.Digest()
			}
			if row.Source == rule.Source {
				row.Gateway = gateway.NextHop
			} else {
				row.Prefix = facts.Return.Prefix
			}
		}
		nodes[0] = confirmTopologyFixture(t, stamp, nodes[0], o)
	}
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
	mesh := MeshRouteInput{AuthorityID: "authority", ObservedAt: stamp, EgressID: "mesh-exit", Request: request, OriginIngressPointID: originPoint}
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
	if scopedSubject {
		wrongScope := mesh
		wrongScope.OriginIngressPointID = "other-ingress"
		if _, err := pinObservedMeshPath(wrongScope, proof); err == nil {
			t.Fatal("the prepared subject was rebound to an ingress point without a matching signed report")
		}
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
	if proposedPF {
		mesh.PreparedPF = &prepared
	}
	attached, err := PrepareMixedMeshInputs(inputs, mesh, stamp)
	if err != nil || ValidateMixedMeshPreparation(attached) != nil {
		t.Fatalf("the browser preparation did not accept the matching OpenWrt terminal: %v", err)
	}
	if proposedPF {
		snapshots[2] = attached.Capabilities
	}
	catalog, err := InventoryEgressCatalog("tenant", MixedRouteReleaseCompilerV3, snapshots)
	if err != nil || !slices.ContainsFunc(catalog, func(candidate domain.InventoryEgressCandidate) bool {
		return candidate.NodeID == "c" && candidate.Platform == "openwrt" &&
			candidate.EgressID == pin.EgressID && candidate.PolicySelectable
	}) {
		t.Fatalf("prepared OpenWrt terminal was missing from policy exit choices: %v", err)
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
	if pfOrigin {
		if len(steps) != 12 || steps[a].Scope.Platform != RoutePlatformOPNsense || steps[b].Scope.Platform != RoutePlatformLinux ||
			steps[c].Scope.Platform != RoutePlatformOpenWrt || slot("a", domain.PrepareReturn) >= slot("b", domain.PrepareReturn) {
			t.Fatalf("three native stages or their reply dependencies are missing: %+v", steps)
		}
		projected, err := ProjectStagedRouteNodeArtifact(raw, "tenant", steps[a].Scope, hash)
		if err != nil {
			t.Fatal(err)
		}
		artifact, _, err := VerifyStagedRouteNodeArtifact(projected, "tenant", steps[a].Scope, domain.PrepareReturn, hash)
		if err != nil || artifact.OPNsense == nil {
			t.Fatalf("the PF projection lost its exact FIB 0 return: %v", err)
		}
		if proposedPF && (artifact.OPNsense.Native.Policy == nil || len(artifact.OPNsense.PreparedPaths) != 1 ||
			artifact.OPNsense.PreparedPaths[0] != pin.PreparedPFOrigin || slot("a", domain.ProtectIngress) >= c) {
			t.Fatal("the staged PF policy has no native program or ingress protection prerequisite")
		}
		if !proposedPF && (len(artifact.OPNsense.ReturnPaths) != 1 ||
			artifact.OPNsense.ReturnPaths[0].MeshOrigin == nil || artifact.OPNsense.ReturnPaths[0].Route != pin.PFOrigin.Return) {
			t.Fatalf("the PF projection lost its exact FIB 0 return: %+v %v", artifact.OPNsense, err)
		}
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
	if proposedPF {
		capabilities.PreparedPF = []OPNsensePolicyCapabilities{prepared}
		capabilities.PreparedPF[0].Preparation.PathDigest = strings.Repeat("f", 64)
		writeCaps()
		if _, _, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV3, snapshots); err == nil {
			t.Fatal("a different signed PF preparation reached publication")
		}
		capabilities.PreparedPF[0] = prepared
	}
	capabilities.OpenWrt[0].Preparation.RoutingDigest = strings.Repeat("f", 64)
	writeCaps()
	if _, _, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV3, snapshots); err == nil {
		t.Fatal("a different OpenWrt native preparation reached publication")
	}
}

func preparedPFMeshFixture(t *testing.T, request ObservedTopologyRequest, gateway domain.OPNsenseGateway, facts domain.InventoryOPNsensePath) (OPNsensePolicyCapabilities, domain.InventoryOPNsensePreparedPath) {
	t.Helper()
	model, _ := opnsensePolicyFixture()
	src, dst := netip.PrefixFrom(request.Class.Source.First, 32), netip.PrefixFrom(request.Class.Destination.First, 32)
	model.NodeID = "a"
	model.Sources = []domain.OPNsensePolicySource{{SubjectID: request.SubjectID, InterfaceKey: "lan", Device: "lan", Source: src}}
	model.Egresses = []domain.OPNsensePolicyEgress{{ID: "wireguard-next", Gateway: gateway, MinimumMTU: 1280}}
	policy := domain.Policy{Default: &domain.Action{Kind: domain.ActionBlock}, Rules: []domain.Rule{{
		ID: "native-draft", Match: domain.Match{Sources: []netip.Prefix{src}, Destinations: []netip.Prefix{dst},
			Protocols: []uint8{17}, DestinationPorts: []domain.PortRange{{First: 4443, Last: 4443}}},
		Action: domain.Action{Kind: domain.ActionRoute, Egress: "wireguard-next"},
	}}}
	program, err := CompileOPNsensePolicyProgram("tenant", policy, model)
	if err != nil || len(program.Rules) < 2 || program.Rules[0].Action != domain.ActionRoute {
		t.Fatalf("prepared PF fixture: %v", err)
	}
	p := domain.OPNsensePolicyPreparation{SchemaVersion: domain.OPNsensePolicyPreparationVersion, Program: program,
		OriginalRows:      []string{`<rule uuid="12345678-1234-5678-9234-123456789abc"><enabled>0</enabled></rule>`},
		GroupBeforeDigest: strings.Repeat("a", 64), CandidateGroupDigest: strings.Repeat("b", 64), ProtectionGroupDigest: strings.Repeat("c", 64),
		ExternalModelDigest: strings.Repeat("d", 64), NativeUnmanagedDigest: strings.Repeat("e", 64), NativeBeforeDigest: strings.Repeat("f", 64),
		PathDigest: strings.Repeat("1", 64), NativeCandidateDigest: policyDigest(RenderOPNsensePolicy(program))}
	return OPNsensePolicyCapabilities{SchemaVersion: OPNsensePolicyCapabilitiesSchema, Preparation: p, EnrolledExecutionVerified: true},
		domain.InventoryOPNsensePreparedPath{PreparationDigest: p.Digest(), RuleUUID: program.Rules[0].UUID,
			Protocol: 17, DestinationPort: 4443, Destination: dst.Addr(), NextHop: facts.NextHop, Return: facts.Return}
}

func TestOpenWrtSuccessorRetainsOtherTerminalClasses(t *testing.T) {
	source, destination := netip.MustParseAddr("192.0.2.11"), netip.MustParseAddr("203.0.113.10")
	pin := MeshPathPin{SubjectID: "lan-device", EgressID: "dorm-wan", Source: source, Destination: destination,
		TerminalProof: strings.Repeat("a", 64),
		ForwardNative: []meshNativeHop{{Ingress: "wg_then", Egress: "wan", Gateway: netip.MustParseAddr("192.0.2.1")}},
		ReturnNative:  []meshNativeHop{{Prefix: netip.MustParsePrefix("192.0.2.0/24")}}}
	policy := domain.Policy{Default: &domain.Action{Kind: domain.ActionBlock}, Rules: []domain.Rule{{
		ID: "lan", Order: 1, Match: domain.Match{Destinations: []netip.Prefix{netip.PrefixFrom(destination, 32)},
			Protocols: []uint8{6}, DestinationPorts: []domain.PortRange{{First: 80, Last: 80}}},
		Action: domain.Action{Kind: domain.ActionRoute, Egress: pin.EgressID},
	}}}
	prior := openWrtTerminalFixture(t, pin, policy).Preparation
	prior.Candidate.Paths[0].VerifyFW4Forwarding = true
	next := domain.OpenWrtMeshPreparation{PreservePriorRoutes: true, Prior: &prior, SubjectID: "wg-device",
		Source: netip.MustParseAddr("192.0.2.12"), Destination: netip.MustParseAddr("203.0.113.90"), Protocol: 6, Port: 80}
	if indexes, err := retainedOpenWrtMeshRoutes(next); err != nil || !slices.Equal(indexes, []int{0}) {
		t.Fatalf("a new device lost the active terminal path: %v %v", indexes, err)
	}
	next.Source, next.Destination = source, destination
	if _, err := retainedOpenWrtMeshRoutes(next); err == nil {
		t.Fatal("another role was allowed to replace the same native packet class")
	}
	next.SubjectID = pin.SubjectID
	if indexes, err := retainedOpenWrtMeshRoutes(next); err != nil || len(indexes) != 0 {
		t.Fatalf("replacing the same class would duplicate a route: %v %v", indexes, err)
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

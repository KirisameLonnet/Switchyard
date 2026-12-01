package compiler

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

type pfAttachmentInputs struct {
	linuxInventory hostInventory
	linuxCaps      hostCapabilities
	pfInventory    opnsenseInventory
	pfCaps         opnsenseCapabilitySnapshot
}

func mixedPFAttachmentInputs(t *testing.T) pfAttachmentInputs {
	t.Helper()
	plan, capability, _, provider := routedAttachmentFixture(t)
	capability.DirectRoutes = []linuxDirectRoute{}
	route := plan.Program.Routes[0]
	witness := capability.Attachments[0]
	original := witness.Trace.Return.States[2]
	reply := witness.Trace.Forward.States[0]
	destination := domain.ForwardingState{ID: "destination", NodeID: "destination", TenantID: "tenant", Family: domain.PathIPv4,
		IngressInterfaceID: "eth0", RoutingContextID: "main", PacketContextID: "original"}
	replySource := destination
	replySource.ID, replySource.PacketContextID = "destination-reply", "reply"
	sourceHost := netip.PrefixFrom(route.Source, 32)
	destHost := netip.PrefixFrom(route.Destination, 32)
	liveNetwork := netip.MustParsePrefix("203.0.113.0/24")
	clientNetwork := netip.MustParsePrefix("192.0.2.0/24")

	edge := func(from, to domain.ForwardingState, device string, selected, connected netip.Prefix, gateway netip.Addr) domain.PathHopObservation {
		return domain.PathHopObservation{
			Selection: domain.ForwardingSelection{StateID: from.ID, NextStateID: to.ID, Kind: domain.ForwardSelected,
				RouteID: from.ID + "-route", NextHopID: from.ID + "-next", LinkID: from.ID + "-link", OutgoingInterfaceID: device},
			ReceivingInterfaceID: to.IngressInterfaceID, Link: domain.PathLinkIP, SelectedPrefix: selected, ConnectedPrefix: connected,
			Gateway: gateway, OutgoingMTU: 1500, IncomingMTU: 1500,
		}
	}
	outgoing := edge(original, destination, route.Egress, destHost, liveNetwork, route.Destination)
	incoming := edge(replySource, reply, "eth0", clientNetwork, liveNetwork, netip.MustParseAddr("203.0.113.1"))
	direction := func(ref domain.PathSnapshotRef, states []domain.ForwardingState, hops []domain.PathHopObservation) domain.DirectionalPathInput {
		out := domain.DirectionalPathInput{StartStateID: states[0].ID, GoalStateID: states[len(states)-1].ID, Snapshot: ref, Complete: true, States: states}
		for _, hop := range hops {
			out.Selections = append(out.Selections, hop.Selection)
		}
		return out
	}
	mkWitness := func(fwd, back []domain.ForwardingState, hops, returnHops []domain.PathHopObservation) domain.PathWitnessInput {
		return domain.PathWitnessInput{
			Trace: domain.PathTraceInput{TenantID: "tenant", Family: domain.PathIPv4,
				Forward: direction(witness.Trace.Return.Snapshot, fwd, hops), Return: direction(witness.Trace.Forward.Snapshot, back, returnHops)},
			IngressSourceRange: sourceHost, PacketContexts: witness.PacketContexts, ForwardHops: hops, ReturnHops: returnHops,
		}
	}
	class := PacketClass{Source: AddressClass{route.Source, route.Source}, Destination: AddressClass{route.Destination, route.Destination},
		Protocols: []uint16{6}, Ports: &domain.PortRange{First: 18081, Last: 18081}}
	regions := func(path domain.PathWitnessInput) *PathClassObservations {
		rows := func(selections []domain.ForwardingSelection, packets PacketClass) []PathSelectionRegion {
			var out []PathSelectionRegion
			for _, selection := range selections {
				out = append(out, PathSelectionRegion{Packets: packets, Selection: selection})
			}
			return out
		}
		return &PathClassObservations{Forward: rows(path.Trace.Forward.Selections, class), Return: rows(path.Trace.Return.Selections, reverseClass(class))}
	}
	chain := func(name string) domain.LinuxRouteChain {
		return domain.LinuxRouteChain{Table: "owned", Chain: name, LeaseID: name, BaseDigest: strings.Repeat("d", 64)}
	}
	linux := plan.scope()
	linuxPath := mkWitness([]domain.ForwardingState{original, destination}, []domain.ForwardingState{replySource, reply},
		[]domain.PathHopObservation{outgoing}, []domain.PathHopObservation{incoming})
	linuxIngress := compileIngress{TenantID: "tenant", SubjectID: "linux-role", NodeID: linux.NodeID, NamespaceID: linux.NamespaceID,
		Interface: route.Ingress, Sources: []netip.Prefix{sourceHost}}
	egress := hostEgressCapability{ID: "primary", LeaseID: "egress-primary", State: hostEgressAvailable, Interface: route.Egress,
		RoutingContextID: original.RoutingContextID, Gateway: route.Destination, Mark: 82, Mask: 255, Table: 101, LookupPriority: 1100, TerminalPriority: 1101}
	backup := egress
	backup.ID, backup.LeaseID, backup.State = "backup", "egress-backup", hostEgressUnavailable
	backup.Mark, backup.Table, backup.LookupPriority, backup.TerminalPriority = 83, 102, 1102, 1103

	var out pfAttachmentInputs
	out.linuxInventory = hostInventory{SchemaVersion: LinuxEgressChoiceInventorySchema, Complete: true, Ingress: []compileIngress{linuxIngress},
		Witnesses: []hostPathWitness{{NamespaceID: linux.NamespaceID, SubjectID: linuxIngress.SubjectID, EgressID: egress.ID, Path: linuxPath, Regions: regions(linuxPath)}}}
	out.linuxCaps = hostCapabilities{SchemaVersion: LinuxEgressChoiceCapabilitiesSchema, Nodes: []hostNodeCapability{
		{NodeID: linux.NodeID, NamespaceID: linux.NamespaceID, OwnerTenant: "tenant", NFTVersion: "1.1.6",
			Prerouting: chain("pre"), Forwarding: chain("fwd"), Egresses: []hostEgressCapability{egress, backup}, Return: &capability},
	}}

	pf := provider.Native.scope()
	rule := provider.Native.Routes[0].Candidates[0].Evidence.Rule
	pfIngress := compileIngress{TenantID: "tenant", SubjectID: "pf-role", NodeID: pf.NodeID, NamespaceID: pf.NamespaceID,
		Interface: rule.Device, Sources: []netip.Prefix{sourceHost}}
	out.pfInventory = opnsenseInventory{SchemaVersion: OPNsenseRouteInventorySchema, Complete: true, Ingress: []compileIngress{pfIngress}}
	binding := opnsenseRuleBinding{SubjectID: pfIngress.SubjectID}
	for _, candidate := range []struct{ egress, gateway string }{{"primary", "198.51.100.3"}, {"backup", "198.51.100.1"}} {
		rule.TargetGateway.Name, rule.TargetGateway.NextHop = candidate.egress, netip.MustParseAddr(candidate.gateway)
		pfHops := append(slices.Clone(witness.ReturnHops), outgoing)
		pfHops[1].Gateway = rule.TargetGateway.NextHop
		pfPath := mkWitness(append(slices.Clone(witness.Trace.Return.States), destination),
			append([]domain.ForwardingState{replySource}, witness.Trace.Forward.States...), pfHops,
			append([]domain.PathHopObservation{incoming}, witness.ForwardHops...))
		out.pfInventory.Witnesses = append(out.pfInventory.Witnesses, opnsensePathWitness{NodeID: pf.NodeID,
			hostPathWitness: hostPathWitness{NamespaceID: pf.NamespaceID, SubjectID: pfIngress.SubjectID,
				EgressID: candidate.egress, Path: pfPath, Regions: regions(pfPath)}})
		evidence := domain.OPNsenseRuleEvidence{SchemaVersion: domain.OPNsenseRuleEvidenceSchema, SystemVersion: domain.OPNsenseScopedRuleVersion,
			Rule: rule, PFRulePosition: 4, PFRuleDigest: rule.ModelDigest, PFRulesDigest: rule.ModelDigest}
		binding.Candidates = append(binding.Candidates, opnsenseGatewayCandidate{EgressID: candidate.egress, Evidence: evidence})
	}
	out.pfCaps = opnsenseCapabilitySnapshot{SchemaVersion: OPNsenseRouteCapabilitiesSchema, Nodes: []opnsenseNodeCapability{
		{NodeID: pf.NodeID, NamespaceID: pf.NamespaceID, OwnerTenant: "tenant", Rules: []opnsenseRuleBinding{binding}},
	}}
	return out
}

func (inputs pfAttachmentInputs) snapshots(t *testing.T) []domain.Snapshot {
	t.Helper()
	encode := func(value any) json.RawMessage {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	snapshots := []domain.Snapshot{
		{Kind: domain.SnapshotIntent, Content: []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},
			"addressGroups":[],"rules":[{"id":"policy","order":1,"match":{"sources":["192.0.2.2/32"],"destinations":["203.0.113.80/32"],
			"protocols":[6],"destinationPorts":[{"first":18081,"last":18081}]},"action":{"kind":"route","egress":"primary","alternatives":["backup"]}}]}`)},
		{Kind: domain.SnapshotInventory, Content: encode(mixedObservation{MixedRouteInventorySchemaV2, encode(inputs.linuxInventory), encode(inputs.pfInventory)})},
		{Kind: domain.SnapshotCapabilities, Content: encode(mixedObservation{MixedRouteCapabilitiesSchemaV2, encode(inputs.linuxCaps), encode(inputs.pfCaps)})},
		{Kind: domain.SnapshotSources, Content: []byte(`{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"tenant","sources":[]}`)},
	}
	for i := range snapshots {
		snapshot := &snapshots[i]
		snapshot.Content = []byte(strings.NewReplacer(`"First":`, `"first":`, `"Last":`, `"last":`).Replace(string(snapshot.Content)))
		snapshot.Version, snapshot.Digest = "pf-attachment-1", transitFixtureDigest(snapshot.Content)
	}
	return snapshots
}

func TestMixedPFAttachmentCompilesCandidateAndProjectsBothScopes(t *testing.T) {
	inputs := mixedPFAttachmentInputs(t)
	snapshots := inputs.snapshots(t)
	if err := ValidateObservations("tenant", MixedRouteReleaseCompilerV2, snapshots); err != nil {
		t.Fatalf("release observation validation: %v", err)
	}
	raw, hash, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV2, snapshots)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(snapshots)
	if repeated, repeatedHash, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV2, snapshots); err != nil || repeatedHash != hash || !bytes.Equal(repeated, raw) {
		t.Fatalf("snapshot traversal changed the staged artifact: %v", err)
	}

	linux := StagedRouteScope{RouteScope{"linux", "ns"}, RoutePlatformLinux}
	pf := StagedRouteScope{RouteScope{"pf", "pf-ns"}, RoutePlatformOPNsense}
	scoped := func(scope StagedRouteScope) (StagedRouteNodeArtifact, StagedRouteOperation) {
		t.Helper()
		projected, err := ProjectStagedRouteNodeArtifact(raw, "tenant", scope, hash)
		if err != nil {
			t.Fatal(err)
		}
		artifact, stage, err := VerifyStagedRouteNodeArtifact(projected, "tenant", scope, domain.ActivateIngress, hash)
		if err != nil {
			t.Fatal(err)
		}
		return artifact, stage
	}
	local, linuxActive := scoped(linux)
	remote, pfActive := scoped(pf)
	attachments := local.Linux.ReturnAttachments
	pfRoute := remote.OPNsense.Native.Routes[0]
	pfReturn := remote.OPNsense.ReturnPaths[0]
	digest, err := pfReturnProofDigest(pfReturn)
	if err != nil || len(attachments) != 1 || !slices.Equal(attachments[0].Peers, []LinuxPFReturnReference{{pf.RouteScope, pfReturn.RuleUUID, digest}}) ||
		len(pfRoute.Candidates) != 2 || pfRoute.Candidates[0].EgressID != "primary" || pfRoute.Candidates[1].EgressID != "backup" ||
		attachments[0].Witness.ReturnHops[1].Gateway != pfRoute.Candidates[1].Evidence.Rule.TargetGateway.NextHop {
		t.Fatalf("attachment didn't bind the shared PF return and matching standby candidate: %v", err)
	}
	hasPrerequisite := func(operation StagedRouteOperation, scope StagedRouteScope, required domain.NativeStage) bool {
		return slices.ContainsFunc(operation.Prerequisites, func(step StagedRouteStep) bool {
			return step.Scope == scope && step.Step.Stage == required
		})
	}
	if !hasPrerequisite(linuxActive, pf, domain.ProtectIngress) || !hasPrerequisite(pfActive, linux, domain.ActivateIngress) {
		t.Fatal("activation did not retain the upstream protection and downstream activation ordering")
	}
	protocol, port := uint8(6), uint16(18081)
	flow := domain.Flow{Source: pfReturn.Route.Destination, Destination: pfReturn.ReplySource, Protocol: &protocol, DestinationPort: &port}
	explained, err := ExplainCompiledTraffic(raw, "tenant", hash, CompiledPacket{NodeID: linux.NodeID, NamespaceID: linux.NamespaceID,
		Interface: "lan", SubjectID: "linux-role", Flow: flow})
	if err != nil || explained.LinuxReturnAttachment == nil ||
		!slices.Equal(explained.LinuxReturnAttachment.Peers, attachments[0].Peers) {
		t.Fatalf("Linux traffic explanation lost the shared PF proof: %v", err)
	}
	explained, err = ExplainCompiledTraffic(raw, "tenant", hash, CompiledPacket{NodeID: pf.NodeID, NamespaceID: pf.NamespaceID,
		Interface: "pf-client", SubjectID: "pf-role", Flow: flow})
	if err != nil || explained.NativePFReturn == nil || *explained.NativePFReturn != pfReturn.Route || len(explained.PlannedPFGateways) != 2 {
		t.Fatalf("PF traffic explanation lost the candidate set or shared return: %v", err)
	}

	slices.Reverse(inputs.pfCaps.Nodes[0].Rules[0].Candidates)
	slices.Reverse(inputs.pfInventory.Witnesses)
	mirrored, mirroredHash, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV2, inputs.snapshots(t))
	var first, second mixedRouteCompilationV2
	if err != nil || json.Unmarshal(raw, &first) != nil || json.Unmarshal(mirrored, &second) != nil ||
		!sameNativeSteps(first.Steps, second.Steps) || mirroredHash == hash {
		t.Fatalf("observation ordering changed native steps or failed to bind changed snapshot bytes: %v", err)
	}
	first.Inputs, first.PlanHash = second.Inputs, second.PlanHash
	if normalized, err := json.Marshal(first); err != nil || !bytes.Equal(normalized, mirrored) {
		t.Fatalf("observation ordering changed the normalized IR or platform artifacts: %v", err)
	}
	slices.Reverse(second.OPNsense[0].Native.Routes[0].Candidates)
	rebound, reboundHash := rebindLinuxOriginArtifact(t, second)
	if _, err := ProjectStagedRouteNodeArtifact(rebound, "tenant", pf, reboundHash); err == nil {
		t.Fatal("a rebound artifact accepted PF order that disagrees with the frozen policy")
	}
	t.Logf("PF attachment to the standby candidate verified PlanHash %s, one shared PF return and both activation dependencies", hash)
}

func TestMixedPFAttachmentRejectsUnprovenCandidate(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*pfAttachmentInputs, *domain.PathWitnessInput)
	}{
		{"ambiguous-gateway", func(inputs *pfAttachmentInputs, _ *domain.PathWitnessInput) {
			candidates := inputs.pfCaps.Nodes[0].Rules[0].Candidates
			candidates[0].Evidence.Rule.TargetGateway.NextHop = candidates[1].Evidence.Rule.TargetGateway.NextHop
			inputs.pfInventory.Witnesses[0].Path.ForwardHops[1].Gateway = inputs.pfInventory.Witnesses[1].Path.ForwardHops[1].Gateway
		}},
		{"wrong-gateway", func(_ *pfAttachmentInputs, witness *domain.PathWitnessInput) {
			witness.ReturnHops[1].Gateway = netip.MustParseAddr("198.51.100.4")
		}},
		{"wrong-return-prefix", func(_ *pfAttachmentInputs, witness *domain.PathWitnessInput) {
			local := netip.MustParsePrefix("192.0.2.2/32")
			witness.ForwardHops[1].SelectedPrefix, witness.ForwardHops[1].ConnectedPrefix = local, local
		}},
		{"wrong-fib", func(_ *pfAttachmentInputs, witness *domain.PathWitnessInput) {
			witness.Trace.Return.States[1].RoutingContextID = "fib-99"
		}},
		{"wrong-provider-scope", func(inputs *pfAttachmentInputs, _ *domain.PathWitnessInput) {
			inputs.pfInventory.Witnesses[1].NamespaceID = "foreign-pf"
		}},
		{"different-candidate-return", func(inputs *pfAttachmentInputs, _ *domain.PathWitnessInput) {
			inputs.pfInventory.Witnesses[1].Path.Trace.Return.Snapshot.Version = "2"
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			inputs := mixedPFAttachmentInputs(t)
			test.change(&inputs, &inputs.linuxCaps.Nodes[0].Return.Attachments[0])
			raw, hash, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV2, inputs.snapshots(t))
			var diagnostic CompileDiagnostic
			if !errors.As(err, &diagnostic) || diagnostic.Code != "unreachable-path" || diagnostic.Field != "inventory.witnesses" || len(raw) != 0 || hash != "" {
				t.Fatalf("unproven PF attachment did not fail with a stable path diagnostic: %v", err)
			}
		})
	}
}

package compiler

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func routedAttachmentFixture(t *testing.T) (LinuxStagedPlan, linuxReturnCapability, []domain.PathWitnessInput, OPNsenseStagedPlan) {
	t.Helper()
	addr := netip.MustParseAddr
	prefix := netip.MustParsePrefix
	state := func(id, node, device, context, packet string) domain.ForwardingState {
		return domain.ForwardingState{ID: id, TenantID: "tenant", Family: domain.PathIPv4, NodeID: node, IngressInterfaceID: device, RoutingContextID: context, PacketContextID: packet}
	}
	witness := domain.PathWitnessInput{Trace: domain.PathTraceInput{TenantID: "tenant", Family: domain.PathIPv4}, IngressSourceRange: prefix("203.0.113.80/32"),
		PacketContexts: []domain.PathPacketContext{{ID: "reply", Source: addr("203.0.113.80"), Destination: addr("192.0.2.2"), Length: 1400},
			{ID: "original", Source: addr("192.0.2.2"), Destination: addr("203.0.113.80"), Length: 1400}}}
	direction := func(name string, states []domain.ForwardingState, devices, prefixes, connected, gateways []string) (domain.DirectionalPathInput, []domain.PathHopObservation) {
		out := domain.DirectionalPathInput{StartStateID: states[0].ID, GoalStateID: states[len(states)-1].ID, Complete: true, States: states,
			Snapshot: domain.PathSnapshotRef{SourceID: "attachment-" + name, Version: "1", Digest: strings.Repeat("a", 64)}}
		var hops []domain.PathHopObservation
		for i, device := range devices {
			edge := domain.ForwardingSelection{StateID: states[i].ID, Kind: domain.ForwardSelected, NextStateID: states[i+1].ID,
				RouteID: name + "-route-" + device, NextHopID: name + "-next-" + device, OutgoingInterfaceID: device, LinkID: name + "-wire-" + device}
			hop := domain.PathHopObservation{Selection: edge, ReceivingInterfaceID: states[i+1].IngressInterfaceID, Link: domain.PathLinkIP,
				SelectedPrefix: prefix(prefixes[i]), ConnectedPrefix: prefix(connected[i]), OutgoingMTU: 1500, IncomingMTU: 1500}
			if gateways[i] != "" {
				hop.Gateway = addr(gateways[i])
			}
			out.Selections = append(out.Selections, edge)
			hops = append(hops, hop)
		}
		return out, hops
	}
	witness.Trace.Forward, witness.ForwardHops = direction("reply", []domain.ForwardingState{
		state("reply-linux", "linux", "chosen", "table-254", "reply"), state("reply-pf", "pf", "pf-transit", "fib-0", "reply"), state("reply-client", "client", "eth0", "main", "reply")},
		[]string{"lan", "pf-client"}, []string{"192.0.2.0/24", "192.0.2.0/24"}, []string{"198.51.100.0/29", "192.0.2.0/24"}, []string{"198.51.100.2", ""})
	witness.Trace.Return, witness.ReturnHops = direction("original", []domain.ForwardingState{
		state("original-client", "client", "lo", "main", "original"), state("original-pf", "pf", "pf-client", "fib-0", "original"), state("original-linux", "linux", "lan", "table-101", "original")},
		[]string{"eth0", "pf-transit"}, []string{"0.0.0.0/0", "203.0.113.80/32"}, []string{"192.0.2.0/24", "198.51.100.0/29"}, []string{"192.0.2.1", "198.51.100.1"})
	if _, err := ValidatePathWitness(witness); err != nil {
		t.Fatal(err)
	}
	original := state("main-linux", "linux", "lan", "table-101", "main")
	plan := LinuxStagedPlan{LinuxHostNativePlan: LinuxHostNativePlan{Program: domain.LinuxRoutedProgram{NodeID: "linux", NamespaceID: "ns", Routes: []domain.LinuxRouteSelection{
		{RuleID: "policy", Ingress: "lan", Egress: "chosen", Source: addr("192.0.2.2"), Destination: addr("203.0.113.80"), MaxPacketBytes: 1400},
	}}, Paths: []domain.PathTraceResult{{Forward: domain.DirectionalPathTrace{StateIDs: []string{original.ID}}}}}}
	capability := linuxReturnCapability{Table: 254, RoutingContext: "table-254", RoutedRoutes: []linuxRoutedReturnRoute{
		{Interface: "lan", Prefix: prefix("192.0.2.0/24"), Gateway: addr("198.51.100.2"), GatewayPrefix: prefix("198.51.100.0/29")},
	}, Attachments: []domain.PathWitnessInput{witness}}
	var err error
	plan.Return, err = capability.lower(plan.Program, nil)
	if err != nil {
		t.Fatal(err)
	}
	main := []domain.PathWitnessInput{{Trace: domain.PathTraceInput{Forward: domain.DirectionalPathInput{StartStateID: original.ID, States: []domain.ForwardingState{original}}}}}
	rule := domain.OPNsenseFilterRule{UUID: "5f0217da-1933-4dde-a621-000000000001", Lease: "routed-test", ModelDigest: strings.Repeat("b", 64), Family: "inet",
		InterfaceKey: "clients", Device: "pf-client", Sequence: 100, Protocol: "tcp", Source: addr("192.0.2.2"), Destination: addr("203.0.113.80"), DestinationPort: 18081,
		CurrentGateway: domain.OPNsenseGateway{Name: "old", InterfaceKey: "transit", Device: "pf-transit", NextHop: addr("198.51.100.3")},
		TargetGateway:  domain.OPNsenseGateway{Name: "target", InterfaceKey: "transit", Device: "pf-transit", NextHop: addr("198.51.100.1")}}
	provider := OPNsenseStagedPlan{Native: OPNsenseNativePlan{NodeID: "pf", NamespaceID: "pf-ns", Routes: []OPNsensePlannedRoute{
		{RuleID: "policy", Candidates: []OPNsensePlannedGateway{{Evidence: domain.OPNsenseRuleEvidence{Rule: rule}}}},
	}}, ReturnPaths: []OPNsenseReturnPath{{RuleUUID: rule.UUID, ReplySource: rule.Destination, Snapshot: witness.Trace.Forward.Snapshot,
		State: witness.Trace.Forward.States[1], Selection: witness.Trace.Forward.Selections[1], Peer: witness.Trace.Forward.States[2],
		Route: domain.OPNsenseReturnRoute{SchemaVersion: domain.OPNsenseReturnRouteSchema, Destination: rule.Source, Device: rule.Device, Prefix: prefix("192.0.2.0/24")}}}}
	return plan, capability, main, provider
}

func TestRoutedLinuxReturnBindsCompleteAttachmentAndPFStage(t *testing.T) {
	plan, capability, main, provider := routedAttachmentFixture(t)
	if !capability.valid() {
		t.Fatal("complete routed attachment capability was rejected")
	}
	graph := make(mixedStageGraph)
	if err := bindLinuxReturnAttachments("tenant", &plan, &capability, main, []OPNsenseStagedPlan{provider}, graph, nil, nil); err != nil {
		t.Fatal(err)
	}
	release := mixedRouteCompilationV2{Linux: []LinuxStagedPlan{plan}, OPNsense: []OPNsenseStagedPlan{provider}}
	var err error
	release.Steps, err = graph.steps(release)
	if err != nil || !plan.validReturn("tenant", release.Steps) || !validMixedReturnAttachments("tenant", release) {
		t.Fatalf("routed return lost its local proof or remote stage: %v", err)
	}
	for _, stage := range []domain.NativeStage{domain.PrepareReturn, domain.ActivateIngress} {
		changed := slices.Clone(release.Steps)
		id := mixedStageID(RoutePlatformLinux, mixedStageRef{plan.scope(), stage})
		for i := range changed {
			if changed[i].ID == id {
				changed[i].Prerequisites = nil
			}
		}
		if plan.validReturn("tenant", changed) {
			t.Fatalf("removing %s prerequisites preserved routed readiness", stage)
		}
	}
	forged := plan
	forged.ReturnAttachments = slices.Clone(plan.ReturnAttachments)
	forged.ReturnAttachments[0].Peers = slices.Clone(plan.ReturnAttachments[0].Peers)
	forged.ReturnAttachments[0].Peers[0].ProofDigest = strings.Repeat("0", 64)
	release.Linux = []LinuxStagedPlan{forged}
	if validMixedReturnAttachments("tenant", release) {
		t.Fatal("a fabricated PF proof digest satisfied the published attachment")
	}
}

func TestRoutedReturnRefusesUnboundAttachmentInputs(t *testing.T) {
	for _, name := range []string{"missing", "wrong-gateway", "wrong-ingress-context", "unknown-router", "wrong-pf-path", "wrong-pf-ingress", "range"} {
		t.Run(name, func(t *testing.T) {
			plan, capability, main, provider := routedAttachmentFixture(t)
			switch name {
			case "missing":
				capability.Attachments = nil
			case "wrong-gateway":
				plan.Return.Gateways[0].Gateway = netip.MustParseAddr("198.51.100.4")
			case "wrong-ingress-context":
				main[0].Trace.Forward.States[0].RoutingContextID = "other-context"
			case "unknown-router":
				capability.Attachments[0].Trace.Forward.States[1].NodeID = "unknown"
			case "wrong-pf-path":
				provider.ReturnPaths[0].Route.Prefix = netip.MustParsePrefix("192.0.2.2/32")
			case "wrong-pf-ingress":
				provider.Native.Routes[0].Candidates[0].Evidence.Rule.TargetGateway.NextHop = netip.MustParseAddr("198.51.100.4")
			case "range":
				plan.Program.Routes[0].SourceLast = netip.MustParseAddr("192.0.2.3")
			}
			if err := bindLinuxReturnAttachments("tenant", &plan, &capability, main, []OPNsenseStagedPlan{provider}, make(mixedStageGraph), nil, nil); err == nil {
				t.Fatal("an incomplete or inconsistent routed attachment was compiled")
			}
		})
	}
}

func TestRoutedReturnCapabilityCannotSilentlyUseBareGateway(t *testing.T) {
	_, capability, _, _ := routedAttachmentFixture(t)
	capability.Attachments = nil
	if capability.valid() {
		t.Fatal("a bare reachable gateway substituted for complete source attachment evidence")
	}
}

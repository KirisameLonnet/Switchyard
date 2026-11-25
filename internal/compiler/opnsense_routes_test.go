package compiler

import (
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestOPNsenseIPv6UDPRequiresBoundIngressAndReturn(t *testing.T) {
	inventory, capabilities, policy := opnsenseIPv6UDPFixture()
	given := inventory.Witnesses[0]
	ingress, err := blockClassifications("tenant", inventory.Ingress)
	if err != nil {
		t.Fatal(err)
	}
	scope := compileNodeScope{"n2", "pf"}
	rules, err := indexOPNsenseRules(capabilities.Nodes[0], ingress[scope])
	if err != nil {
		t.Fatal(err)
	}
	observed := opnsenseObservations{ingresses: ingress,
		rules: map[compileNodeScope]map[opnsenseSelector]opnsenseRuleBinding{scope: rules}, paths: make(map[opnsensePathKey]opnsenseObservedPath)}
	if err := observed.recordPath("tenant", given); err != nil {
		t.Fatal(err)
	}
	classes := 0
	plan, err := observed.lower(scope, policy, &classes, nil)
	if err != nil || len(plan.Routes) != 1 || len(plan.Routes[0].Candidates) != 1 ||
		plan.Routes[0].Candidates[0].Path.Family != domain.PathIPv6 {
		t.Fatalf("exact IPv6 UDP policy did not produce a plan: %v", err)
	}

	for _, change := range []func(*opnsensePathWitness){
		func(w *opnsensePathWitness) { w.Path.Trace.Return.States[1].RoutingContextID = "foreign-fib" },
		func(w *opnsensePathWitness) { w.Path.ReturnHops[0].IncomingMTU = 1279 },
	} {
		broken := given
		broken.Path.Trace.Return.States = append([]domain.ForwardingState{}, given.Path.Trace.Return.States...)
		broken.Path.ReturnHops = append([]domain.PathHopObservation{}, given.Path.ReturnHops...)
		observed.paths = make(map[opnsensePathKey]opnsenseObservedPath)
		change(&broken)
		if err := observed.recordPath("tenant", broken); err == nil {
			t.Fatal("OPNsense accepted an unproven IPv6 return")
		}
	}
}

func opnsenseIPv6UDPFixture() (opnsenseInventory, opnsenseCapabilitySnapshot, domain.Policy) {
	path := pathWitnessFixture()
	source := netip.MustParseAddr("2001:db8:10::2")
	dest := netip.MustParseAddr("2001:db8:20::3")
	gateway := netip.MustParseAddr("fe80::1")
	prefix := netip.PrefixFrom(source, 128)
	path.Trace.Family, path.IngressSourceRange = domain.PathIPv6, prefix
	path.PacketContexts[0].Source, path.PacketContexts[0].Destination = source, dest
	path.PacketContexts[1].Source, path.PacketContexts[1].Destination = dest, source
	path.Trace.Forward.States[1].RoutingContextID = opnsenseRoutingContext
	path.Trace.Return.States[1].NodeID, path.Trace.Return.States[1].RoutingContextID = "n2", opnsenseRoutingContext
	path.Trace.Return.Selections[1].OutgoingInterfaceID = "if-b"
	forward := PacketClass{Source: AddressClass{source, source}, Destination: AddressClass{dest, dest},
		Protocols: []uint16{17}, Ports: &domain.PortRange{First: 41721, Last: 41721}}
	regions := PathClassObservations{}
	bindDirection := func(direction domain.DirectionalPathInput, hops []domain.PathHopObservation, packets PacketClass) []PathSelectionRegion {
		for i := range direction.States {
			direction.States[i].Family = domain.PathIPv6
		}
		out := make([]PathSelectionRegion, len(hops))
		for i, selection := range direction.Selections {
			hops[i].Selection = selection
			hops[i].SelectedPrefix = netip.MustParsePrefix("::/0")
			hops[i].ConnectedPrefix = netip.MustParsePrefix("fe80::/64")
			hops[i].Gateway = gateway
			out[i] = PathSelectionRegion{Packets: packets, Selection: selection}
		}
		return out
	}
	regions.Forward = bindDirection(path.Trace.Forward, path.ForwardHops, forward)
	regions.Return = bindDirection(path.Trace.Return, path.ReturnHops, reverseClass(forward))

	digest := strings.Repeat("a", 64)
	current := domain.OPNsenseGateway{Name: "A", InterfaceKey: "opt1", Device: "if-b", NextHop: gateway}
	slot := domain.OPNsenseFilterRule{UUID: "290573a1-bc47-489b-9c45-13f18393b687", Lease: "pf-lease", ModelDigest: digest,
		Family: "inet6", InterfaceKey: "lan", Device: "if-b", Sequence: 12, Protocol: "udp", Source: source, Destination: dest,
		DestinationPort: 41721, CurrentGateway: current, TargetGateway: current}
	evidence := domain.OPNsenseRuleEvidence{SchemaVersion: domain.OPNsenseRuleEvidenceSchema, SystemVersion: domain.OPNsenseScopedRuleVersion,
		Rule: slot, PFRulePosition: 4, PFRuleDigest: digest, PFRulesDigest: digest}
	ingress := compileIngress{TenantID: "tenant", SubjectID: "pf-role", NodeID: "n2", NamespaceID: "pf", Interface: "if-b", Sources: []netip.Prefix{prefix}}
	node := opnsenseNodeCapability{NodeID: ingress.NodeID, NamespaceID: ingress.NamespaceID, OwnerTenant: ingress.TenantID,
		Rules: []opnsenseRuleBinding{{SubjectID: ingress.SubjectID, Candidates: []opnsenseGatewayCandidate{{"exit", evidence}}}}}
	given := opnsensePathWitness{NodeID: "n2", hostPathWitness: hostPathWitness{
		SubjectID: ingress.SubjectID, EgressID: "exit", NamespaceID: "pf", Path: path, Regions: &regions,
	}}
	policy := domain.Policy{Default: &domain.Action{Kind: domain.ActionBlock}, Rules: []domain.Rule{{ID: "udp", Order: 10,
		Action: domain.Action{Kind: domain.ActionRoute, Egress: "exit"},
		Match: domain.Match{Sources: []netip.Prefix{prefix}, Destinations: []netip.Prefix{netip.PrefixFrom(dest, 128)},
			Protocols: []uint8{17}, DestinationPorts: []domain.PortRange{{First: 41721, Last: 41721}}}}}}
	return opnsenseInventory{SchemaVersion: OPNsenseRouteInventorySchema, Complete: true, Ingress: []compileIngress{ingress}, Witnesses: []opnsensePathWitness{given}},
		opnsenseCapabilitySnapshot{SchemaVersion: OPNsenseRouteCapabilitiesSchema, Nodes: []opnsenseNodeCapability{node}}, policy
}

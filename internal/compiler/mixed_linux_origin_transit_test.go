package compiler

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func linuxOriginSnapshots(t *testing.T) []domain.Snapshot {
	t.Helper()
	addr, prefix := netip.MustParseAddr, netip.MustParsePrefix
	chain := func(name string) domain.LinuxRouteChain {
		return domain.LinuxRouteChain{Table: "owned", Chain: name, LeaseID: name, BaseDigest: strings.Repeat("d", 64)}
	}
	caps := hostCapabilities{SchemaVersion: LinuxTransportCapabilitiesSchema, Nodes: []hostNodeCapability{
		{NodeID: "linux-ingress", NamespaceID: "ns", OwnerTenant: "tenant", NFTVersion: "1.1.6", Prerouting: chain("pre"), Forwarding: chain("fwd"),
			Return: &linuxReturnCapability{Table: 254, RoutingContext: "table-254", DirectRoutes: []linuxDirectRoute{}}},
		{NodeID: "linux-transit", NamespaceID: "ns", OwnerTenant: "tenant", NFTVersion: "1.1.6", Prerouting: chain("pre"), Forwarding: chain("fwd"),
			Return: &linuxReturnCapability{Table: 254, TransitContext: "table-254"}},
	}}
	inv := hostInventory{SchemaVersion: LinuxTransportInventorySchema, Complete: true}
	var rules []string
	for _, row := range []struct {
		family                                                                                                              domain.PathAddressFamily
		id, source, sourcePrefix, transitGateway, ingressGateway, interconnect, destination, destinationGateway, destPrefix string
	}{
		{domain.PathIPv4, "v4", "192.0.2.2", "192.0.2.0/24", "198.51.100.1", "198.51.100.2", "198.51.100.0/24", "203.0.113.80", "203.0.113.1", "203.0.113.0/24"},
		{domain.PathIPv6, "v6", "2001:db8:1::2", "2001:db8:1::/64", "2001:db8:2::1", "2001:db8:2::2", "2001:db8:2::/64", "2001:db8:3::80", "2001:db8:3::1", "2001:db8:3::/64"},
	} {
		source, destination := addr(row.source), addr(row.destination)
		sourceHost, destHost := netip.PrefixFrom(source, source.BitLen()), netip.PrefixFrom(destination, destination.BitLen())
		state := func(id, node, device, context, packet string) domain.ForwardingState {
			return domain.ForwardingState{ID: row.id + "-" + id, TenantID: "tenant", Family: row.family, NodeID: node,
				IngressInterfaceID: device, RoutingContextID: context, PacketContextID: packet}
		}
		ref := domain.PathSnapshotRef{SourceID: "native-" + row.id, Version: "1", Digest: strings.Repeat("a", 64)}
		direction := func(states []domain.ForwardingState, devices, selected, connected, gateways []string) (domain.DirectionalPathInput, []domain.PathHopObservation) {
			out := domain.DirectionalPathInput{StartStateID: states[0].ID, GoalStateID: states[len(states)-1].ID, Complete: true, Snapshot: ref, States: states}
			var hops []domain.PathHopObservation
			for i, device := range devices {
				edge := domain.ForwardingSelection{StateID: states[i].ID, NextStateID: states[i+1].ID, Kind: domain.ForwardSelected,
					RouteID: states[i].ID + "-route", NextHopID: states[i+1].ID + "-next", OutgoingInterfaceID: device, LinkID: states[i].ID + "-link"}
				hop := domain.PathHopObservation{Selection: edge, ReceivingInterfaceID: states[i+1].IngressInterfaceID,
					Link: domain.PathLinkIP, SelectedPrefix: prefix(selected[i]), ConnectedPrefix: prefix(connected[i]), OutgoingMTU: 1500, IncomingMTU: 1500}
				if gateways[i] != "" {
					hop.Gateway = addr(gateways[i])
				}
				out.Selections = append(out.Selections, edge)
				hops = append(hops, hop)
			}
			return out, hops
		}
		originalSource := state("source", "source", "lo", "main", "original")
		originalTransit := state("transit", "linux-transit", "lan-out", "table-101", "original")
		originalIngress := state("ingress", "linux-ingress", "lan", "table-101", "original")
		originalDestination := state("destination", "destination", "eth0", "main", "original")
		replyDestination := state("reply-destination", "destination", "lo", "main", "reply")
		replyIngress := state("reply-ingress", "linux-ingress", "chosen", "table-254", "reply")
		replyTransit := state("reply-transit", "linux-transit", "pf-link", "table-254", "reply")
		replySource := state("reply-source", "source", "eth0", "main", "reply")
		f, fh := direction([]domain.ForwardingState{originalTransit, originalIngress, originalDestination},
			[]string{"pf-link", "chosen"}, []string{destHost.String(), destHost.String()}, []string{row.interconnect, row.destPrefix}, []string{row.ingressGateway, row.destination})
		r, rh := direction([]domain.ForwardingState{replyDestination, replyIngress, replyTransit},
			[]string{"eth0", "lan"}, []string{row.sourcePrefix, row.sourcePrefix}, []string{row.destPrefix, row.interconnect}, []string{row.destinationGateway, row.transitGateway})
		packets := []domain.PathPacketContext{{ID: "original", Source: source, Destination: destination, Length: 1400}, {ID: "reply", Source: destination, Destination: source, Length: 1400}}
		flow := PacketClass{Source: AddressClass{source, source}, Destination: AddressClass{destination, destination}, Protocols: []uint16{6}, Ports: &domain.PortRange{First: 4443, Last: 4443}}
		regions := func(d domain.DirectionalPathInput, packets PacketClass) []PathSelectionRegion {
			var out []PathSelectionRegion
			for _, edge := range d.Selections {
				out = append(out, PathSelectionRegion{Selection: edge, Packets: packets})
			}
			return out
		}
		for i := range caps.Nodes {
			node, device, egress, gateway := "linux-ingress", "lan", "chosen", row.destination
			forward, forwardHops, back, backHops := f, fh, r, rh
			// Each scope has its own complete path; the ingress suffix shares
			// the exact selections used by the upstream transit's forward path.
			if i == 0 {
				forward = f
				forward.States = slices.Clone(f.States[1:])
				forward.Selections = slices.Clone(f.Selections[1:])
				forward.StartStateID = originalIngress.ID
				forwardHops = slices.Clone(fh[1:])
				back = r
				back.States = slices.Clone(r.States[:2])
				back.Selections = slices.Clone(r.Selections[:1])
				back.GoalStateID = replyIngress.ID
				backHops = slices.Clone(rh[:1])
			} else {
				node, device, egress, gateway = "linux-transit", "lan-out", "pf-link", row.ingressGateway
				forward, forwardHops, back, backHops = f, fh, r, rh
			}
			inv.Ingress = append(inv.Ingress, compileIngress{TenantID: "tenant", SubjectID: "role", NodeID: node, NamespaceID: "ns", Interface: device, Sources: []netip.Prefix{sourceHost}})
			inv.Witnesses = append(inv.Witnesses, hostPathWitness{SubjectID: "role", EgressID: "exit", NamespaceID: "ns",
				Path: domain.PathWitnessInput{Trace: domain.PathTraceInput{TenantID: "tenant", Family: row.family, Forward: forward, Return: back},
					ForwardHops: forwardHops, ReturnHops: backHops, IngressSourceRange: sourceHost, PacketContexts: packets},
				Regions: &PathClassObservations{Forward: regions(forward, flow), Return: regions(back, reverseClass(flow))}})
			caps.Nodes[i].Egresses = append(caps.Nodes[i].Egresses, hostEgressCapability{ID: "exit", LeaseID: "egress-" + row.id, Interface: egress,
				RoutingContextID: "table-101", Gateway: addr(gateway), Mark: 82, Mask: 255, Table: 101, LookupPriority: 1100, TerminalPriority: 1101})
		}
		af, afh := direction([]domain.ForwardingState{replyIngress, replyTransit, replySource}, []string{"lan", "lan-out"},
			[]string{row.sourcePrefix, row.sourcePrefix}, []string{row.interconnect, row.sourcePrefix}, []string{row.transitGateway, ""})
		ar, arh := direction([]domain.ForwardingState{originalSource, originalTransit, originalIngress}, []string{"eth0", "pf-link"},
			[]string{destHost.String(), destHost.String()}, []string{row.sourcePrefix, row.interconnect}, []string{source.Prev().String(), row.ingressGateway})
		caps.Nodes[0].Return.RoutedRoutes = append(caps.Nodes[0].Return.RoutedRoutes, linuxRoutedReturnRoute{Interface: "lan", Prefix: prefix(row.sourcePrefix), Gateway: addr(row.transitGateway), GatewayPrefix: prefix(row.interconnect)})
		caps.Nodes[0].Return.Attachments = append(caps.Nodes[0].Return.Attachments, domain.PathWitnessInput{Trace: domain.PathTraceInput{TenantID: "tenant", Family: row.family, Forward: af, Return: ar},
			ForwardHops: afh, ReturnHops: arh, IngressSourceRange: destHost, PacketContexts: packets})
		caps.Nodes[1].Return.DirectRoutes = append(caps.Nodes[1].Return.DirectRoutes, linuxDirectRoute{Interface: "lan-out", Prefix: prefix(row.sourcePrefix)})
		rules = append(rules, fmt.Sprintf(`{"id":"route-%s","order":%d,"match":{"sources":["%s"],"destinations":["%s"],"protocols":[6],"destinationPorts":[{"first":4443,"last":4443}]},"action":{"kind":"route","egress":"exit"}}`, row.id, len(rules)+1, sourceHost, destHost))
	}
	pfInv, pfCaps, _ := opnsenseIPv6UDPFixture()
	for _, w := range pfInv.Witnesses {
		for _, states := range [][]domain.ForwardingState{w.Path.Trace.Forward.States, w.Path.Trace.Return.States} {
			for i := range states {
				if states[i].NodeID == "n1" {
					states[i].NodeID = "pf-neighbor"
				}
			}
		}
	}
	rules = append(rules, `{"id":"pf","order":3,"match":{"sources":["2001:db8:10::2/128"],"destinations":["2001:db8:20::3/128"],"protocols":[17],"destinationPorts":[{"first":41721,"last":41721}]},"action":{"kind":"route","egress":"exit"}}`)
	encode := func(value any) json.RawMessage {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	input := []domain.Snapshot{
		{Kind: domain.SnapshotIntent, Content: []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[` + strings.Join(rules, ",") + `]}`)},
		{Kind: domain.SnapshotInventory, Content: encode(mixedObservation{MixedRouteInventorySchemaV2, encode(inv), encode(pfInv)})},
		{Kind: domain.SnapshotCapabilities, Content: encode(mixedObservation{MixedRouteCapabilitiesSchemaV2, encode(caps), encode(pfCaps)})},
		{Kind: domain.SnapshotSources, Content: []byte(`{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"tenant","sources":[]}`)},
	}
	for i := range input {
		input[i].Content = []byte(strings.NewReplacer(`"First":`, `"first":`, `"Last":`, `"last":`).Replace(string(input[i].Content)))
		input[i].Version = "linux-origin-1"
		input[i].Digest = transitFixtureDigest(input[i].Content)
	}
	return input
}

func TestMixedLinuxOriginTransitCompilesAndProjects(t *testing.T) {
	snapshots := linuxOriginSnapshots(t)
	if err := ValidateObservations("tenant", MixedRouteReleaseCompilerV2, snapshots); err != nil {
		t.Fatal("formal observation validation rejected the fixture", err)
	}
	raw, hash, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV2, snapshots)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range []string{"linux-ingress", "linux-transit"} {
		scope := StagedRouteScope{RouteScope{node, "ns"}, RoutePlatformLinux}
		projection, err := ProjectStagedRouteNodeArtifact(raw, "tenant", scope, hash)
		if err != nil {
			t.Fatal(err)
		}
		artifact, _, err := VerifyStagedRouteNodeArtifact(projection, "tenant", scope, domain.PrepareReturn, hash)
		if err != nil {
			t.Fatal(err)
		}
		if node == "linux-ingress" && (len(artifact.Linux.ReturnAttachments) != 2 || len(artifact.Linux.ReturnAttachments[0].LinuxPeers) != 1) {
			t.Fatal("missing consumer reference")
		}
		if node == "linux-transit" && (len(artifact.Linux.Return.Transit) != 2 || artifact.Linux.Return.Transit[0].ConsumerPlatform != "linux") {
			t.Fatal("missing Linux consumer proof")
		}
	}
	slices.Reverse(snapshots)
	repeated, repeatedHash, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV2, snapshots)
	if err != nil || hash != repeatedHash || !bytes.Equal(raw, repeated) {
		t.Fatal("unstable compilation", err)
	}
	protocol, port := uint8(6), uint16(4443)
	explained, err := ExplainCompiledTraffic(raw, "tenant", hash, CompiledPacket{NodeID: "linux-ingress", NamespaceID: "ns", Interface: "lan", SubjectID: "role",
		Flow: domain.Flow{Source: netip.MustParseAddr("192.0.2.2"), Destination: netip.MustParseAddr("203.0.113.80"), Protocol: &protocol, DestinationPort: &port}})
	if err != nil || explained.LinuxReturnAttachment == nil || len(explained.LinuxReturnAttachment.LinuxPeers) != 1 {
		t.Fatal("missing exact attachment explanation", err)
	}
}

func TestMixedLinuxOriginTransitRejectsUnprovenInputs(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*hostCapabilities)
	}{
		{"missing-provider-capability", func(c *hostCapabilities) { c.Nodes[1].Return = nil }},
		{"missing-transit-context", func(c *hostCapabilities) { c.Nodes[1].Return.TransitContext = "" }},
		{"wrong-transit-context", func(c *hostCapabilities) { c.Nodes[1].Return.TransitContext = "other-table" }},
		{"wrong-original-context", func(c *hostCapabilities) {
			c.Nodes[0].Return.Attachments[0].Trace.Return.States[1].RoutingContextID = "other-table"
		}},
		{"wrong-return-prefix", func(c *hostCapabilities) {
			c.Nodes[1].Return.DirectRoutes[0].Prefix = netip.MustParsePrefix("192.0.2.128/25")
		}},
		{"unknown-scope", func(c *hostCapabilities) {
			for _, states := range [][]domain.ForwardingState{c.Nodes[0].Return.Attachments[0].Trace.Forward.States, c.Nodes[0].Return.Attachments[0].Trace.Return.States} {
				for i := range states {
					if states[i].NodeID == "linux-transit" {
						states[i].NodeID = "unknown-router"
					}
				}
			}
		}},
		{"different-original-selection", func(c *hostCapabilities) {
			w := &c.Nodes[0].Return.Attachments[0]
			w.Trace.Return.Selections[1].RouteID = "other-route"
			w.ReturnHops[1].Selection = w.Trace.Return.Selections[1]
		}},
		{"incomplete-mtu", func(c *hostCapabilities) {
			c.Nodes[0].Return.Attachments[0].PacketContexts[0].Length = 1300
			c.Nodes[0].Return.Attachments[0].PacketContexts[1].Length = 1300
		}},
		{"nat", func(c *hostCapabilities) {
			c.Nodes[0].Return.Attachments[0].NATLeases = []domain.PathNATLease{{ID: "nat", TenantID: "tenant", NodeID: "linux-transit"}}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			snapshots := linuxOriginSnapshots(t)
			for i := range snapshots {
				if snapshots[i].Kind != domain.SnapshotCapabilities {
					continue
				}
				var outer mixedObservation
				var caps hostCapabilities
				if json.Unmarshal(snapshots[i].Content, &outer) != nil || json.Unmarshal(outer.Linux, &caps) != nil {
					t.Fatal("invalid fixture")
				}
				test.change(&caps)
				var err error
				outer.Linux, err = json.Marshal(caps)
				if err != nil {
					t.Fatal(err)
				}
				snapshots[i].Content, err = json.Marshal(outer)
				if err != nil {
					t.Fatal(err)
				}
				snapshots[i].Digest = transitFixtureDigest(snapshots[i].Content)
			}
			raw, hash, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV2, snapshots)
			var diagnostic CompileDiagnostic
			if raw != nil || hash != "" || !errors.As(err, &diagnostic) || diagnostic.Code != "unreachable-path" && diagnostic.Code != "unsupported-capability" &&
				!(test.name == "nat" && diagnostic.Code == "ownership-conflict") {
				t.Fatalf("unproven attachment returned a plan or unstable error: %v", err)
			}
		})
	}
}

func rebindLinuxOriginArtifact(t *testing.T, artifact mixedRouteCompilationV2) ([]byte, string) {
	t.Helper()
	digests := map[string]string{}
	for _, plan := range artifact.Linux {
		raw, err := json.Marshal(plan)
		if err != nil {
			t.Fatal(err)
		}
		digests[plan.Program.NodeID] = transitFixtureDigest(raw)
	}
	for _, plan := range artifact.OPNsense {
		raw, err := json.Marshal(plan)
		if err != nil {
			t.Fatal(err)
		}
		digests[plan.Native.NodeID] = transitFixtureDigest(raw)
	}
	for i := range artifact.Steps {
		artifact.Steps[i].ArtifactDigest = digests[artifact.Steps[i].NodeID]
	}
	ir, err := json.Marshal(artifact.IR)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := BindNativePlan("tenant", artifact.Inputs, ir, artifact.Steps)
	if err != nil {
		t.Fatal(err)
	}
	artifact.PlanHash, artifact.Steps = bound.Hash, bound.Steps
	raw, err := json.Marshal(artifact)
	if err != nil {
		t.Fatal(err)
	}
	return raw, bound.Hash
}

func TestMixedLinuxOriginTransitRejectsReboundForgeries(t *testing.T) {
	raw, _, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV2, linuxOriginSnapshots(t))
	if err != nil {
		t.Fatal(err)
	}
	consumer := StagedRouteScope{RouteScope{"linux-ingress", "ns"}, RoutePlatformLinux}
	provider := StagedRouteScope{RouteScope{"linux-transit", "ns"}, RoutePlatformLinux}
	for _, test := range []struct {
		name   string
		change func(*mixedRouteCompilationV2)
	}{
		{"missing-reference", func(a *mixedRouteCompilationV2) { a.Linux[0].ReturnAttachments[0].LinuxPeers = nil }},
		{"wrong-reference", func(a *mixedRouteCompilationV2) {
			a.Linux[0].ReturnAttachments[0].LinuxPeers[0].ProofDigest = strings.Repeat("f", 64)
		}},
		{"wrong-provider-scope", func(a *mixedRouteCompilationV2) {
			a.Linux[0].ReturnAttachments[0].LinuxPeers[0].Provider.NamespaceID = "other"
		}},
		{"orphan-proof", func(a *mixedRouteCompilationV2) { a.Linux[1].Return.Transit[0].ConsumerRouteIndex = 2 }},
		{"wrong-provider-route", func(a *mixedRouteCompilationV2) { a.Linux[1].Return.Transit[0].ProviderRouteIndex = 1 }},
		{"duplicate-proof", func(a *mixedRouteCompilationV2) {
			a.Linux[1].Return.Transit = append(a.Linux[1].Return.Transit, a.Linux[1].Return.Transit[0])
		}},
		{"missing-proof", func(a *mixedRouteCompilationV2) { a.Linux[1].Return.Transit = a.Linux[1].Return.Transit[1:] }},
		{"unknown-platform", func(a *mixedRouteCompilationV2) { a.Linux[1].Return.Transit[0].ConsumerPlatform = "other" }},
		{"return-context", func(a *mixedRouteCompilationV2) { a.Linux[1].Return.Transit[0].State.RoutingContextID = "other" }},
		{"wrong-original-path", func(a *mixedRouteCompilationV2) {
			a.Linux[0].ReturnAttachments[0].Witness.Trace.Return.States[1].ID = "other"
		}},
		{"missing-prepare-edge", func(a *mixedRouteCompilationV2) {
			removeOriginEdge(a, consumer, domain.PrepareReturn, provider, domain.PrepareReturn)
		}},
		{"missing-protect-edge", func(a *mixedRouteCompilationV2) {
			removeOriginEdge(a, consumer, domain.ActivateIngress, provider, domain.ProtectIngress)
		}},
		{"missing-activation-edge", func(a *mixedRouteCompilationV2) {
			removeOriginEdge(a, provider, domain.ActivateIngress, consumer, domain.ActivateIngress)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var artifact mixedRouteCompilationV2
			if json.Unmarshal(raw, &artifact) != nil {
				t.Fatal("invalid fixture")
			}
			test.change(&artifact)
			forged, hash := rebindLinuxOriginArtifact(t, artifact)
			if _, err := ProjectStagedRouteNodeArtifact(forged, "tenant", consumer, hash); err == nil {
				t.Fatal("forged release survived full verification")
			}
		})
	}
}

func removeOriginEdge(a *mixedRouteCompilationV2, local StagedRouteScope, stage domain.NativeStage, provider StagedRouteScope, prerequisite domain.NativeStage) {
	id, dependency := StagedRouteStepID(local, stage), StagedRouteStepID(provider, prerequisite)
	for i := range a.Steps {
		if a.Steps[i].ID == id {
			a.Steps[i].Prerequisites = slices.DeleteFunc(a.Steps[i].Prerequisites, func(id string) bool { return id == dependency })
		}
	}
}

func TestMixedLinuxOriginTransitExportFixture(t *testing.T) {
	dir := os.Getenv("SWITCHYARD_LINUX_ORIGIN_FIXTURE_DIR")
	if dir == "" {
		t.Skip("explicit fixture export directory required")
	}
	if !filepath.IsAbs(dir) {
		t.Fatal("absolute fixture directory required")
	}
	snapshots := linuxOriginSnapshots(t)
	raw, hash, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV2, snapshots)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, raw []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("plan.json", raw)
	write("plan-hash", []byte(hash+"\n"))
	write("tenant", []byte("tenant\n"))
	input, err := json.Marshal(snapshots)
	if err != nil {
		t.Fatal(err)
	}
	write("snapshots.json", input)
	for _, row := range []struct{ name, node string }{{"ingress.json", "linux-ingress"}, {"transit.json", "linux-transit"}} {
		projection, err := ProjectStagedRouteNodeArtifact(raw, "tenant", StagedRouteScope{RouteScope{row.node, "ns"}, RoutePlatformLinux}, hash)
		if err != nil {
			t.Fatal(err)
		}
		write(row.name, projection)
	}
	t.Logf("exported dual-stack Linux-origin PlanHash %s", hash)
}

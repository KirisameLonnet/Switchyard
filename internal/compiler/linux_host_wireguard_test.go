package compiler

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestCompileDirectWireGuardBindsReciprocalPeers(t *testing.T) {
	for _, family := range []domain.PathAddressFamily{domain.PathIPv4, domain.PathIPv6} {
		t.Run(string(family), func(t *testing.T) {
			capabilities, inventory, intent := directWireGuardCompileFixture(family)
			otherFamily := netip.MustParsePrefix("2001:db8:99::/64")
			if family == domain.PathIPv6 {
				otherFamily = netip.MustParsePrefix("198.51.100.0/24")
			}
			tunnel := capabilities.Nodes[0].Egresses[0].WireGuard
			for _, peer := range []*domain.LinuxWireGuardPeer{&tunnel.Local, &tunnel.Remote} {
				peer.AllowedIPs = append(peer.AllowedIPs, otherFamily)
				slices.SortFunc(peer.AllowedIPs, domain.CompareInventoryWireGuardPrefix)
			}
			snapshots := wireGuardSnapshots(t, capabilities, inventory, intent)
			raw, hash, err := CompileArtifact("tenant", LinuxWireGuardReleaseCompiler, snapshots)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := VerifyLinuxHostArtifact(raw, "tenant", "n1", "ns", hash)
			if err != nil || len(plan.Plan.Program.Routes) != 1 {
				t.Fatalf("verified release lost the direct route: %v", err)
			}
			route := plan.Plan.Program.Routes[0]
			if route.Gateway.IsValid() || route.WireGuard == nil || route.NativeNextHop() != route.Destination ||
				!slices.Contains(route.WireGuard.Local.AllowedIPs, otherFamily) || !slices.Contains(route.WireGuard.Remote.AllowedIPs, otherFamily) ||
				!bytes.Contains(plan.Plan.ForwardingNFT, []byte(`"right":"`+route.Destination.String()+`"`)) {
				t.Fatalf("unexpected direct native guard: %+v", route)
			}
			slices.Reverse(snapshots)
			second, nextHash, err := CompileArtifact("tenant", LinuxWireGuardReleaseCompiler, snapshots)
			if err != nil || hash != nextHash || !bytes.Equal(raw, second) {
				t.Fatalf("ordering the same source set changed the artifact: %v", err)
			}
			plan.Plan.Program.Routes[0].WireGuard.Local.Endpoint = netip.MustParseAddrPort("198.18.1.30:51822")
			if VerifyLinuxHostNodeArtifact(plan, "tenant", "n1", "ns", hash) == nil {
				t.Fatal("node verifier accepted a rewritten tunnel")
			}
			if _, _, err := CompileArtifact("tenant", LinuxExistingNATReleaseCompiler, snapshots); err == nil {
				t.Fatal("a different compiler version accepted a direct route input")
			}
		})
	}
}

func TestCompileDirectWireGuardRejectsMissingOrChangedPath(t *testing.T) {
	for _, check := range []struct {
		name   string
		code   string
		change func(*hostCapabilities, *hostInventory)
	}{
		{"peer identity", "ownership-conflict", func(c *hostCapabilities, _ *hostInventory) {
			c.Nodes[0].Egresses[0].WireGuard.Remote.PeerKeyDigest = strings.Repeat("c", 64)
		}},
		{"reciprocal observation", "unreachable-path", func(_ *hostCapabilities, i *hostInventory) {
			i.Witnesses[0].Path.ReturnHops[0].PeerOutboundAllowed = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
		}},
		{"wrong gateway", "ownership-conflict", func(c *hostCapabilities, _ *hostInventory) {
			c.Nodes[0].Egresses[0].Gateway = netip.MustParseAddr("198.51.100.10")
		}},
		{"legacy profile", "ownership-conflict", func(c *hostCapabilities, i *hostInventory) {
			c.SchemaVersion = LinuxExistingNATCapabilitiesSchema
			i.SchemaVersion = LinuxExistingNATInventorySchema
		}},
	} {
		t.Run(check.name, func(t *testing.T) {
			capabilities, inventory, intent := directWireGuardCompileFixture(domain.PathIPv4)
			check.change(&capabilities, &inventory)
			snapshots := wireGuardSnapshots(t, capabilities, inventory, intent)
			version, err := ReleaseCompilerVersion(snapshots[2])
			if err != nil {
				t.Fatal(err)
			}
			raw, hash, err := CompileArtifact("tenant", version, snapshots)
			var diagnostic CompileDiagnostic
			if len(raw) != 0 || hash != "" || !errors.As(err, &diagnostic) || diagnostic.Code != check.code {
				t.Fatalf("compiled invalid tunnel: hash=%s err=%v", hash, err)
			}
		})
	}
}

func TestCompileDirectWireGuardIntervals(t *testing.T) {
	for _, family := range []domain.PathAddressFamily{domain.PathIPv4, domain.PathIPv6} {
		t.Run(string(family), func(t *testing.T) {
			caps, inv, intent := directWireGuardRangeFixture(family)
			snapshots := wireGuardSnapshots(t, caps, inv, intent)
			raw, hash, err := CompileArtifact("tenant", LinuxWireGuardRangeReleaseCompiler, snapshots)
			if err != nil {
				t.Fatal(err)
			}
			artifact, err := VerifyLinuxHostArtifact(raw, "tenant", "n1", "ns", hash)
			if err != nil || VerifyLinuxHostNodeArtifact(artifact, "tenant", "n1", "ns", hash) != nil || len(artifact.Plan.Program.Routes) != 1 {
				t.Fatalf("range proof was rejected: %v", err)
			}
			route := artifact.Plan.Program.Routes[0]
			witness := inv.Witnesses[0]
			if route.WireGuardPrefix != witness.Path.ForwardHops[0].SelectedPrefix ||
				route.SourceLast != witness.Sources.Last || route.DestinationLast != witness.Destinations.Last ||
				!route.UsesDynamicNextHop() || !bytes.Contains(artifact.Plan.ForwardingNFT, []byte(`"^"`)) {
				t.Fatal("the bounded route lost its no-gateway prefix or dynamic guard")
			}
			if _, _, err := CompileArtifact("tenant", LinuxWireGuardReleaseCompiler, snapshots); err == nil {
				t.Fatal("v7 did not reject the v8 profile")
			}
		})
	}
}

func TestCompileDirectWireGuardIntervalsRejectMissingCapabilityAndPeerHoles(t *testing.T) {
	for _, scenario := range []struct {
		name, code string
		edit       func(*hostCapabilities, *hostInventory)
	}{
		{"unknown native feature", "unsupported-capability", func(cap *hostCapabilities, _ *hostInventory) {
			cap.Nodes[0].WireGuardIntervals = false
		}},
		{"gap between allowed endpoints", "unreachable-path", func(cap *hostCapabilities, inv *hostInventory) {
			bounds := inv.Witnesses[0].Destinations
			allowed := []netip.Prefix{netip.PrefixFrom(bounds.First, 32), netip.PrefixFrom(bounds.Last, 32)}
			cap.Nodes[0].Egresses[0].WireGuard.Local.AllowedIPs = allowed
			inv.Witnesses[0].Path.ForwardHops[0].PeerOutboundAllowed = allowed
			inv.Witnesses[0].Path.ReturnHops[0].PeerInboundAllowed = allowed
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			caps, inv, intent := directWireGuardRangeFixture(domain.PathIPv4)
			scenario.edit(&caps, &inv)
			raw, hash, err := CompileArtifact("tenant", LinuxWireGuardRangeReleaseCompiler, wireGuardSnapshots(t, caps, inv, intent))
			var diagnostic CompileDiagnostic
			if len(raw) != 0 || hash != "" || !errors.As(err, &diagnostic) || diagnostic.Code != scenario.code {
				t.Fatalf("invalid interval produced an artifact or wrong diagnostic: %v", err)
			}
		})
	}
}

func TestCompileDirectWireGuardOrderedStandby(t *testing.T) {
	for _, family := range []domain.PathAddressFamily{domain.PathIPv4, domain.PathIPv6} {
		for _, scenario := range []struct {
			primary, standby string
			routes, skipped  int
			code             string
		}{
			{hostEgressUnavailable, hostEgressAvailable, 1, 1, ""},
			{hostEgressUnavailable, hostEgressUnavailable, 0, 2, ""},
			{hostEgressUnknown, hostEgressAvailable, 0, 0, "unknown-egress"},
			{hostEgressAvailable, hostEgressUnknown, 0, 0, "unknown-egress"},
		} {
			t.Run(string(family)+"/"+scenario.primary+"/"+scenario.standby, func(t *testing.T) {
				caps, inv, intent := directWireGuardRangeFixture(family)
				standby := caps.Nodes[0].Egresses[0]
				standby.ID, standby.LeaseID, standby.Mark, standby.Table = "standby", "standby-lease", 83, 100
				standby.LookupPriority, standby.TerminalPriority, standby.State = 1200, 1201, scenario.standby
				primary := &caps.Nodes[0].Egresses[0]
				primary.State = scenario.primary
				caps.Nodes[0].Egresses = append(caps.Nodes[0].Egresses, standby)
				if scenario.primary != hostEgressAvailable {
					inv.Witnesses[0].EgressID = standby.ID
				}
				if scenario.standby == hostEgressUnavailable {
					inv.Witnesses = []hostPathWitness{}
				}
				intent = strings.Replace(intent, `"egress":"tunnel"`, `"egress":"tunnel","alternatives":["standby"]`, 1)
				raw, hash, err := CompileArtifact("tenant", LinuxWireGuardRangeReleaseCompiler, wireGuardSnapshots(t, caps, inv, intent))
				if scenario.code != "" {
					var diagnostic CompileDiagnostic
					if len(raw) != 0 || hash != "" || !errors.As(err, &diagnostic) || diagnostic.Code != scenario.code {
						t.Fatalf("unexpected availability outcome: %v", err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				artifact, err := VerifyLinuxHostArtifact(raw, "tenant", "n1", "ns", hash)
				program := artifact.Plan.Program
				if err != nil || len(program.Routes) != scenario.routes || len(program.UnavailableEgresses) != scenario.skipped {
					t.Fatalf("unexpected standby artifact: %v", err)
				}
				if len(program.Routes) != 0 && program.Routes[0].EgressLeaseID != standby.LeaseID {
					t.Fatal("the primary was used despite an unavailable state")
				}
				for _, proof := range program.UnavailableEgresses {
					if proof.Family != family || proof.WireGuard == nil || proof.Gateway.IsValid() {
						t.Fatal("skipped WireGuard path lost its family and peer identity")
					}
				}
				artifact.Plan.Program.UnavailableEgresses[0].WireGuard.MTU++
				if VerifyLinuxHostNodeArtifact(artifact, "tenant", "n1", "ns", hash) == nil {
					t.Fatal("node verifier accepted an altered skipped peer")
				}
			})
		}
	}
}

func directWireGuardRangeFixture(family domain.PathAddressFamily) (hostCapabilities, hostInventory, string) {
	caps, inv, _ := directWireGuardCompileFixture(family)
	caps.SchemaVersion, inv.SchemaVersion = LinuxWireGuardRangeCapabilitiesSchema, LinuxWireGuardRangeInventorySchema
	caps.Nodes[0].WireGuardIntervals = true
	witness := &inv.Witnesses[0]
	source, destination := witness.Path.PacketContexts[0].Source, witness.Path.PacketContexts[0].Destination
	// IPv6's existing fixture starts at ::1. Move it to the beginning of
	// the /126 so the existing packet remains the low endpoint of the class.
	if family == domain.PathIPv6 {
		destination = netip.MustParseAddr("2001:db8:80::8")
		witness.Path.PacketContexts[0].Destination = destination
		witness.Path.PacketContexts[1].Source = destination
	}
	sourcePrefix := netip.PrefixFrom(source, source.BitLen()-1)
	destPrefix := netip.PrefixFrom(destination, destination.BitLen()-2)
	inv.Ingress[0].Sources[0], witness.Path.IngressSourceRange = sourcePrefix, sourcePrefix
	tunnel := caps.Nodes[0].Egresses[0].WireGuard
	tunnel.Local.AllowedIPs, tunnel.Remote.AllowedIPs = []netip.Prefix{destPrefix}, []netip.Prefix{sourcePrefix}
	forward, back := &witness.Path.ForwardHops[0], &witness.Path.ReturnHops[0]
	forward.SelectedPrefix, back.SelectedPrefix = destPrefix, sourcePrefix
	forward.PeerOutboundAllowed, forward.PeerInboundAllowed = tunnel.Local.AllowedIPs, tunnel.Remote.AllowedIPs
	back.PeerOutboundAllowed, back.PeerInboundAllowed = tunnel.Remote.AllowedIPs, tunnel.Local.AllowedIPs
	witness.Sources = &AddressClass{source, domain.LastPrefixAddress(sourcePrefix)}
	witness.Destinations = &AddressClass{destination, domain.LastPrefixAddress(destPrefix)}
	packets := &witness.Regions.Forward[0].Packets
	packets.Source, packets.Destination = *witness.Sources, *witness.Destinations
	witness.Regions.Return[0].Packets = reverseClass(*packets)
	intent := fmt.Sprintf(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[{"id":"direct-tunnel","order":10,"match":{"sources":["%s"],"destinations":["%s"],"protocols":[17],"destinationPorts":[{"first":4443,"last":4443}]},"action":{"kind":"route","egress":"tunnel"}}]}`, sourcePrefix, destPrefix)
	return caps, inv, intent
}

func directWireGuardCompileFixture(family domain.PathAddressFamily) (hostCapabilities, hostInventory, string) {
	source, destination := netip.MustParseAddr("192.0.2.42"), netip.MustParseAddr("203.0.113.80")
	if family == domain.PathIPv6 {
		source, destination = netip.MustParseAddr("2001:db8:1::42"), netip.MustParseAddr("2001:db8:80::1")
	}
	sourcePrefix, destPrefix := netip.PrefixFrom(source, source.BitLen()), netip.PrefixFrom(destination, destination.BitLen())
	local := domain.LinuxWireGuardPeer{Interface: "wg-a", LocalKeyDigest: strings.Repeat("a", 64), PeerKeyDigest: strings.Repeat("b", 64),
		Endpoint: netip.MustParseAddrPort("198.18.1.2:51822"), MTU: 1420, AllowedIPs: []netip.Prefix{destPrefix}}
	remote := domain.LinuxWireGuardPeer{Interface: "wg-b", LocalKeyDigest: local.PeerKeyDigest, PeerKeyDigest: local.LocalKeyDigest,
		Endpoint: netip.MustParseAddrPort("198.18.1.1:51821"), MTU: 1420, AllowedIPs: []netip.Prefix{sourcePrefix}}
	chain := func(name string) domain.LinuxRouteChain {
		return domain.LinuxRouteChain{Table: "owned", Chain: name, LeaseID: name, BaseDigest: strings.Repeat("d", 64)}
	}
	capabilities := hostCapabilities{SchemaVersion: LinuxWireGuardCapabilitiesSchema, Nodes: []hostNodeCapability{{
		NodeID: "n1", NamespaceID: "ns", OwnerTenant: "tenant", NFTVersion: "1.1.6", Prerouting: chain("pre"), Forwarding: chain("fwd"),
		Egresses: []hostEgressCapability{{ID: "tunnel", LeaseID: "egress-lease", Interface: local.Interface,
			RoutingContextID: "table-1", Family: family, WireGuard: &domain.LinuxWireGuardPath{Local: local, Remote: remote, RouteProtocol: "static"},
			Mark: 82, Mask: 255, Table: 99, LookupPriority: 1100, TerminalPriority: 1101, State: hostEgressAvailable}},
	}}}
	ref := domain.PathSnapshotRef{SourceID: "inventory", Version: "revision-1", Digest: strings.Repeat("d", 64)}
	flow := PacketClass{Source: AddressClass{First: source, Last: source}, Destination: AddressClass{First: destination, Last: destination},
		Protocols: []uint16{17}, Ports: &domain.PortRange{First: 4443, Last: 4443}}
	direction := func(from, to domain.ForwardingState, outbound, inbound domain.LinuxWireGuardPeer, packets PacketClass) (
		domain.DirectionalPathInput, []domain.PathHopObservation, []PathSelectionRegion) {
		from.Family, to.Family = family, family
		step := selectedHop(from.ID, to.ID)
		step.OutgoingInterfaceID, step.LinkID = outbound.Interface, "tunnel-link"
		trace := domain.DirectionalPathInput{StartStateID: from.ID, GoalStateID: to.ID, Snapshot: ref, Complete: true,
			States: []domain.ForwardingState{from, to}, Selections: []domain.ForwardingSelection{step}}
		hops := []domain.PathHopObservation{{Selection: step, ReceivingInterfaceID: inbound.Interface, Link: domain.PathLinkWireGuard,
			SelectedPrefix: outbound.AllowedIPs[0], OutgoingMTU: outbound.MTU, IncomingMTU: inbound.MTU,
			PeerOutboundAllowed: outbound.AllowedIPs, PeerInboundAllowed: inbound.AllowedIPs}}
		return trace, hops, []PathSelectionRegion{{Packets: packets, Selection: step}}
	}
	f, fHops, fRegions := direction(pathState("f1", "n1", "ingress", "table-1", "forward"), pathState("f2", "n2", remote.Interface, "table-2", "forward"), local, remote, flow)
	r, rHops, rRegions := direction(pathState("r1", "n2", "return-ingress", "table-2", "return"), pathState("r2", "n1", local.Interface, "table-1", "return"), remote, local, reverseClass(flow))
	inventory := hostInventory{SchemaVersion: LinuxWireGuardInventorySchema, Complete: true,
		Ingress: []compileIngress{{TenantID: "tenant", SubjectID: "role", NodeID: "n1", NamespaceID: "ns", Interface: "ingress", Sources: []netip.Prefix{sourcePrefix}}},
		Witnesses: []hostPathWitness{{SubjectID: "role", EgressID: "tunnel", NamespaceID: "ns", Regions: &PathClassObservations{Forward: fRegions, Return: rRegions},
			Path: domain.PathWitnessInput{Trace: domain.PathTraceInput{TenantID: "tenant", Family: family, Forward: f, Return: r},
				ForwardHops: fHops, ReturnHops: rHops, IngressSourceRange: sourcePrefix,
				PacketContexts: []domain.PathPacketContext{{ID: "forward", Source: source, Destination: destination, Length: 1420},
					{ID: "return", Source: destination, Destination: source, Length: 1420}}}}},
	}
	intent := fmt.Sprintf(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[{"id":"direct-tunnel","order":10,"match":{"destinations":["%s"],"protocols":[17],"destinationPorts":[{"first":4443,"last":4443}]},"action":{"kind":"route","egress":"tunnel"}}]}`, destination)
	return capabilities, inventory, intent
}

func wireGuardSnapshots(t *testing.T, capabilities hostCapabilities, inventory hostInventory, intent string) []domain.Snapshot {
	t.Helper()
	encode := func(value any) []byte {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	snapshots := []domain.Snapshot{
		{Kind: domain.SnapshotIntent, Content: []byte(intent)},
		{Kind: domain.SnapshotInventory, Content: []byte(strings.NewReplacer(`"First":`, `"first":`, `"Last":`, `"last":`).Replace(string(encode(inventory))))},
		{Kind: domain.SnapshotCapabilities, Content: encode(capabilities)},
		{Kind: domain.SnapshotSources, Content: []byte(`{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"tenant","sources":[]}`)},
	}
	for i := range snapshots {
		digest := sha256.Sum256(snapshots[i].Content)
		snapshots[i].Version, snapshots[i].Digest = "direct-wireguard", hex.EncodeToString(digest[:])
	}
	return snapshots
}

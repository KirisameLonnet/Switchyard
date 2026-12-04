package compiler

import (
	"crypto/ed25519"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"switchyard/internal/domain"
)

func TestObservedTopologyRequiresNativeForwardAndReturn(t *testing.T) {
	stamp, request, nodes, incomplete := observedThreeNodeFixture(t, false)
	a, completeB, c := nodes[0], nodes[1], nodes[2]
	plan, err := PlanObservedTopologyPath("authority", stamp, request, []WireGuardTopologyNode{c, a, completeB})
	if err != nil || len(plan.ForwardScopes) != 3 || plan.ForwardScopes[1].NodeID != "b" || len(plan.ReturnScopes) != 3 ||
		plan.ReturnScopes[0].NodeID != "c" || plan.ReturnScopes[1].NodeID != "b" || plan.ReturnScopes[2].NodeID != "a" {
		t.Fatalf("could not compose the independently signed host route chain: %v %v", plan, err)
	}
	for _, withoutReturn := range incomplete {
		if _, err := PlanObservedTopologyPath("authority", stamp, request, []WireGuardTopologyNode{a, withoutReturn, c}); err == nil {
			t.Fatal("an active tunnel replaced missing forward, no-NAT or return evidence")
		}
	}
	forged := *completeB.Catalog.Observations[0].LastObservation
	forged.Observation.Sequence++
	completeB.Catalog.Observations = []domain.InventoryObservationView{{Freshness: domain.InventoryFresh, LastObservation: &forged}}
	if _, err := PlanObservedTopologyPath("authority", stamp, request, []WireGuardTopologyNode{a, completeB, c}); err == nil {
		t.Fatal("a modified native observation passed the signature check")
	}
}

func TestOpenWrtTerminalApproachDoesNotRequireInstalledExit(t *testing.T) {
	stamp, request, nodes, incomplete := observedThreeNodeFixture(t, true)
	request.Class.Protocols = []uint16{6}
	request.Class.Ports = &domain.PortRange{First: 80, Last: 80}
	exit := nodes[2].Catalog.Observations[0].LastObservation.Observation
	exit.Source.Kind = domain.InventoryOpenWrtNetifd
	exit.Snapshot.Forwarding = nil
	nodes[2] = confirmTopologyFixture(t, stamp, nodes[2], exit)
	approach, ok := OpenWrtMeshIngress("authority", stamp, request, nodes)
	if !ok || len(approach.Hops) != 2 || approach.Hops[0].To.NodeID != "b" ||
		approach.Hops[1].To.NodeID != "c" || approach.PeerDigest != strings.Repeat("d", 64) ||
		approach.IngressNetwork == "" || approach.MaxPacketBytes < request.PacketLength || !approach.VerifiedUntil.After(stamp) {
		t.Fatalf("missing verified approach for OpenWrt preflight: %+v", approach)
	}
	if _, err := PlanObservedTopologyPath("authority", stamp, request, nodes); err == nil {
		t.Fatal("verified links replaced the missing native exit")
	}
	for _, invalidTransit := range incomplete {
		if _, ok := OpenWrtMeshIngress("authority", stamp, request, []WireGuardTopologyNode{nodes[0], invalidTransit, nodes[2]}); ok {
			t.Fatal("preflight accepted a path without matching transit evidence")
		}
	}
}

func TestProposedOPNsenseOriginIsReadOnly(t *testing.T) {
	stamp, request, nodes, _ := observedThreeNodeFixture(t, true)
	o := nodes[0].Catalog.Observations[0].LastObservation.Observation
	o.Source.Kind = domain.InventoryOPNsenseConfigd
	client := &o.Snapshot.Clients.Clients[0]
	client.CandidateID = domain.InventoryClientFingerprint(o.Scope, o.Source, *client)
	request.SourceCandidateID = client.CandidateID
	request.Class.Protocols = []uint16{6}
	request.Class.Ports = &domain.PortRange{First: 443, Last: 443}
	facts := domain.InventoryOPNsensePreparedPath{
		PreparationDigest: strings.Repeat("a", 64),
		RuleUUID:          "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", Protocol: 6, DestinationPort: 443,
		Destination: request.Class.Destination.First,
		NextHop: domain.OPNsenseReturnRoute{SchemaVersion: domain.OPNsenseReturnRouteSchema, Device: "wg-a",
			Destination: netip.MustParseAddr("198.18.0.2"), Prefix: netip.MustParsePrefix("198.18.0.0/30")},
		Return: domain.OPNsenseReturnRoute{SchemaVersion: domain.OPNsenseReturnRouteSchema, Device: "lan",
			Destination: request.Class.Source.First, Prefix: netip.MustParsePrefix("192.0.2.0/24")},
	}
	for i := range o.Snapshot.Forwarding {
		row := &o.Snapshot.Forwarding[i]
		row.Model, row.PreparedOPNsense, row.Table, row.NativeSHA256 = domain.InventoryForwardingOPNsensePreparedModel, facts, 0, facts.Digest()
		if row.Source == facts.Return.Destination {
			row.Gateway = facts.NextHop.Destination
		} else {
			row.Prefix = facts.Return.Prefix
		}
	}
	nodes[0] = confirmTopologyFixture(t, stamp, nodes[0], o)
	path, err := PlanObservedTopologyPath("authority", stamp, request, nodes)
	if err != nil || path.ForwardOrigin.PreparedOPNsense != facts || path.ReturnExit.PreparedOPNsense != facts || len(path.ForwardScopes) != 3 {
		t.Fatalf("proposed OPNsense path: %v, scopes=%v", err, path.ForwardScopes)
	}
	pin, err := pinObservedMeshPath(MeshRouteInput{Request: request, EgressID: "mesh-exit", ObservedAt: stamp, Reports: []MeshNativeReports{
		{Signer: nodes[0].Signer, Observations: nodes[0].Catalog.Observations, InterfaceIdentities: nodes[0].Catalog.InterfaceIdentities},
		{Signer: nodes[1].Signer, Observations: nodes[1].Catalog.Observations, InterfaceIdentities: nodes[1].Catalog.InterfaceIdentities},
		{Signer: nodes[2].Signer, Observations: nodes[2].Catalog.Observations, InterfaceIdentities: nodes[2].Catalog.InterfaceIdentities},
	}}, path)
	if err != nil || pin.PreparedPFOrigin != facts {
		t.Fatalf("prepared route did not keep its source proof: %v", err)
	}
	if _, err := stagedPFPreparations("tenant", nil, []MeshPathPin{pin}); err == nil {
		t.Fatal("a proposed route without signed native preparation was accepted for publication")
	}
	request.Class.Ports = &domain.PortRange{First: 444, Last: 444}
	if _, err := PlanObservedTopologyPath("authority", stamp, request, nodes); err == nil {
		t.Fatal("accepted a port outside the prepared rule")
	}
}

func TestOPNsenseOriginProbeRequiresConfirmedDirectLinkAndExactPacket(t *testing.T) {
	stamp, request, nodes, _ := observedThreeNodeFixture(t, false)
	a := nodes[0].Catalog.Observations[0].LastObservation.Observation
	c := nodes[2].Catalog.Observations[0].LastObservation.Observation
	a.Source.Kind, c.Source.Kind = domain.InventoryOPNsenseConfigd, domain.InventoryOpenWrtNetifd
	a.Snapshot.Forwarding, c.Snapshot.Forwarding = nil, nil
	client := &a.Snapshot.Clients.Clients[0]
	client.CandidateID = domain.InventoryClientFingerprint(a.Scope, a.Source, *client)
	request.SourceCandidateID = client.CandidateID
	request.Class.Protocols = []uint16{6}
	request.Class.Ports = &domain.PortRange{First: 80, Last: 80}
	a.Snapshot.Interfaces[0].NativeConfigID = "interfaces/opt1"
	a.Snapshot.Interfaces[0].EgressPaths = []domain.InventoryEgressPath{{Family: "ipv4", NativeDevice: "wg-a", Gateway: "198.18.0.2"}}
	a.Snapshot.Interfaces[0].WireGuard.Peers[0].PublicKeyDigest = c.Snapshot.Interfaces[0].WireGuard.LocalKeyDigest
	a.Snapshot.Interfaces[1].NativeConfigID = "interfaces/lan"
	c.Snapshot.Interfaces[0].WireGuard.Peers[0].PublicKeyDigest = a.Snapshot.Interfaces[0].WireGuard.LocalKeyDigest
	graph := []WireGuardTopologyNode{confirmTopologyFixture(t, stamp, nodes[0], a), confirmTopologyFixture(t, stamp, nodes[2], c)}
	role := domain.RoleBindingSubject{TenantID: request.TenantID, NodeID: request.Origin.Scope.NodeID,
		IngressPointID: a.Scope.IngressPointID, SubjectID: request.SubjectID}
	candidate, ok := FindOPNsenseMeshOrigin("authority", stamp, request, role, graph)
	if !ok || candidate.Probe.Source.SubjectID != domain.RoleBindingResourceID(role) ||
		candidate.Probe.Source.Device != "lan" || candidate.Probe.ExitKey != "opt1" ||
		candidate.Probe.Gateway.String() != "198.18.0.2" || !candidate.Until.After(stamp) {
		t.Fatalf("did not propose the exact route and confirmed gateway: %+v", candidate)
	}
	if _, err := PlanObservedTopologyPath("authority", stamp, request, graph); err == nil {
		t.Fatal("route-less adjacency was accepted as signed forwarding evidence")
	}
	c.Snapshot.Interfaces[0].WireGuard.Peers[0].AllowedIPs = []netip.Prefix{netip.MustParsePrefix("192.0.2.41/32")}
	graph[1] = confirmTopologyFixture(t, stamp, nodes[2], c)
	if _, ok := FindOPNsenseMeshOrigin("authority", stamp, request, role, graph); ok {
		t.Fatal("proposed a route without source permission on the return peer")
	}
}

func TestInitialOPNsenseProbeUsesObservedTransitAndRequiresReply(t *testing.T) {
	stamp, request, nodes, incomplete := observedThreeNodeFixture(t, true)
	a := nodes[0].Catalog.Observations[0].LastObservation.Observation
	c := nodes[2].Catalog.Observations[0].LastObservation.Observation
	a.Source.Kind, c.Source.Kind = domain.InventoryOPNsenseConfigd, domain.InventoryOpenWrtNetifd
	a.Snapshot.Forwarding, c.Snapshot.Forwarding = nil, nil
	client := &a.Snapshot.Clients.Clients[0]
	client.CandidateID = domain.InventoryClientFingerprint(a.Scope, a.Source, *client)
	request.SourceCandidateID = client.CandidateID
	request.Class.Protocols = []uint16{6}
	request.Class.Ports = &domain.PortRange{First: 80, Last: 80}
	a.Snapshot.Interfaces[0].NativeConfigID = "interfaces/opt1"
	a.Snapshot.Interfaces[0].EgressPaths = []domain.InventoryEgressPath{{Family: "ipv4", NativeDevice: "wg-a", Gateway: "198.18.0.2"}}
	a.Snapshot.Interfaces[1].NativeConfigID = "interfaces/lan"
	nodes[0] = confirmTopologyFixture(t, stamp, nodes[0], a)
	nodes[2] = confirmTopologyFixture(t, stamp, nodes[2], c)
	role := domain.RoleBindingSubject{TenantID: request.TenantID, NodeID: request.Origin.Scope.NodeID,
		IngressPointID: a.Scope.IngressPointID, SubjectID: request.SubjectID}
	candidate, ok := FindOPNsenseMeshOrigin("authority", stamp, request, role, nodes)
	if !ok || candidate.Probe.ExitKey != "opt1" || len(candidate.Transit) != 1 ||
		candidate.Transit[0].Peers[0].Remote.Scope == a.Scope.NodeRecoveryScope {
		t.Fatalf("a policy with no predecessor could not prepare the observed transit: %+v", candidate)
	}
	if _, err := PlanObservedTopologyPath("authority", stamp, request, nodes); err == nil {
		t.Fatal("accepted a path without prepared origin and terminal evidence")
	}
	nodes[1] = incomplete[1]
	if _, ok := FindOPNsenseMeshOrigin("authority", stamp, request, role, nodes); ok {
		t.Fatal("proposed a transit whose reverse lookup was not observed")
	}
}

const enrolledPFFixtureNode = "node-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

func observedThreeNodeFixture(t *testing.T, twoTransitInterfaces bool, enrolledPF ...bool) (time.Time, ObservedTopologyRequest, []WireGuardTopologyNode, []WireGuardTopologyNode) {
	t.Helper()
	stamp := time.Unix(1800000000, 0).UTC()
	src, dst := netip.MustParseAddr("192.0.2.42"), netip.MustParseAddr("203.0.113.80")
	keyA, keyB, keyC := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	secondKey := strings.Repeat("d", 64)
	peer := func(key string, addr netip.Addr) domain.InventoryWireGuardPeer {
		return domain.InventoryWireGuardPeer{PublicKeyDigest: key, AllowedIPs: []netip.Prefix{netip.PrefixFrom(addr, 32)}, LastHandshakeUnix: stamp.Unix()}
	}
	origin := "a"
	if len(enrolledPF) != 0 && enrolledPF[0] {
		origin = enrolledPFFixtureNode
	}
	a := signedWireGuardTopologyNodeForScope(t, stamp, "a", origin, domain.InventoryLinuxNetlink, keyA, peer(keyB, dst))
	b := signedWireGuardTopologyNode(t, stamp, "b", domain.InventoryLinuxNetlink, keyB, peer(keyA, src), peer(keyC, dst))
	c := signedWireGuardTopologyNode(t, stamp, "c", domain.InventoryLinuxNetlink, keyC, peer(keyB, src))
	secondTransit := "interface-b"
	if twoTransitInterfaces {
		b = signedWireGuardTopologyNode(t, stamp, "b", domain.InventoryLinuxNetlink, keyB, peer(keyA, src))
		c = signedWireGuardTopologyNode(t, stamp, "c", domain.InventoryLinuxNetlink, keyC, peer(secondKey, src))
		secondTransit = "interface-b2"
	}
	request := ObservedTopologyRequest{TenantID: "tenant", SubjectID: "role", PacketLength: 512,
		Class:  PacketClass{Source: AddressClass{First: src, Last: src}, Destination: AddressClass{First: dst, Last: dst}, Protocols: []uint16{1}},
		Origin: TopologyEndpoint{Scope: a.Signer.Scope, InterfaceID: "lan"}, Exit: TopologyEndpoint{Scope: c.Signer.Scope, InterfaceID: "wan"}}
	sample := func(from, to string, source, dest netip.Addr) domain.InventoryForwardingSample {
		return domain.InventoryForwardingSample{Source: source, Destination: dest, IngressID: from, OutgoingID: to,
			Table: 254, Prefix: netip.PrefixFrom(dest, 32), Model: domain.InventoryForwardingLinuxModel, NativeSHA256: strings.Repeat("e", 64)}
	}
	withRoutes := func(base WireGuardTopologyNode, edge string, samples ...domain.InventoryForwardingSample) WireGuardTopologyNode {
		t.Helper()
		o := base.Catalog.Observations[0].LastObservation.Observation
		if twoTransitInterfaces && base.Signer.Scope.NodeID == "b" {
			o.Snapshot.Interfaces = append(slices.Clone(o.Snapshot.Interfaces), domain.InventoryInterface{InterfaceID: secondTransit, NativeName: "wg-b2",
				NativeConfigID: "config-b2", AddressFamilies: []string{"ipv4"}, MTU: 1412, Link: domain.InventoryLinkUp,
				Identity: domain.InventoryInterfaceKnown, WireGuard: &domain.InventoryWireGuardInterface{LocalKeyDigest: secondKey, Peers: []domain.InventoryWireGuardPeer{peer(keyC, dst)}}})
		}
		if edge != "" {
			o.Snapshot.Interfaces = append(slices.Clone(o.Snapshot.Interfaces), domain.InventoryInterface{InterfaceID: edge, NativeName: edge,
				NativeConfigID: "config-" + edge, AddressFamilies: []string{"ipv4"}, MTU: 1500, Link: domain.InventoryLinkUp,
				Identity: domain.InventoryInterfaceKnown})
		}
		if edge == "lan" {
			client := domain.InventoryClient{InterfaceID: edge, Kind: "lan", LocalKey: "device", State: "observed",
				Visibility: domain.SubjectIndividual, Sources: []string{"dhcp-v4"}, Addresses: []string{netip.PrefixFrom(src, 32).String()}}
			client.CandidateID = domain.InventoryClientFingerprint(o.Scope, o.Source, client)
			request.SourceCandidateID = client.CandidateID
			o.Snapshot.Clients = &domain.InventoryClientCensus{SchemaVersion: domain.NativeClientCensusVersion, Complete: true,
				Interfaces: []string{edge}, Coverage: []string{"dhcp-v4"}, Clients: []domain.InventoryClient{client}}
		}
		slices.SortFunc(samples, domain.CompareInventoryForwarding)
		o.Snapshot.Forwarding = samples
		return confirmTopologyFixture(t, stamp, base, o)
	}
	a = withRoutes(a, "lan", sample("lan", "interface-a", src, dst), sample("interface-a", "lan", dst, src))
	forwardB := sample("interface-b", secondTransit, src, dst)
	reverseB := sample(secondTransit, "interface-b", dst, src)
	completeB := withRoutes(b, "", forwardB, reverseB)
	exit := sample("interface-c", "wan", src, dst)
	exit.Gateway = netip.MustParseAddr("203.0.113.1")
	c = withRoutes(c, "wan", exit, sample("wan", "interface-c", dst, src))
	return stamp, request, []WireGuardTopologyNode{a, completeB, c}, []WireGuardTopologyNode{b, withRoutes(b, "", forwardB)}
}

func confirmTopologyFixture(t *testing.T, stamp time.Time, base WireGuardTopologyNode, o domain.InventoryObservation) WireGuardTopologyNode {
	t.Helper()
	var err error
	o.SnapshotHash, err = o.Snapshot.Hash()
	if err != nil {
		t.Fatal(err)
	}
	name := base.Signer.Scope.NodeID
	if name == enrolledPFFixtureNode {
		name = "a"
	}
	key := ed25519.NewKeyFromSeed([]byte(strings.Repeat(name, ed25519.SeedSize)))
	proof, err := domain.SignInventoryObservation(o, key)
	if err != nil {
		t.Fatal(err)
	}
	base.Catalog.Observations = []domain.InventoryObservationView{{Freshness: domain.InventoryFresh, LastObservation: &proof}}
	base.Catalog.InterfaceIdentities = map[string]domain.InventoryInterfaceIdentityView{}
	frozen, _ := json.Marshal(proof)
	for _, iface := range o.Snapshot.Interfaces {
		ref := domain.InventoryInterfaceReference{Scope: o.Scope, Source: o.Source, InterfaceID: iface.InterfaceID}
		confirmed, err := domain.BuildInventoryInterfaceConfirmation(domain.InventoryConfirmationRequest{Reference: ref, OperationID: "confirm",
			ObservationSHA256: policyDigest(frozen)}, proof, "actor", 1, stamp)
		if err != nil {
			t.Fatal(err)
		}
		base.Catalog.InterfaceIdentities[ref.Digest()] = domain.InventoryInterfaceIdentityView{State: domain.InventoryIdentityConfirmed, Confirmation: &confirmed}
	}
	return base
}

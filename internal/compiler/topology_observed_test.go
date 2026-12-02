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

func observedThreeNodeFixture(t *testing.T, twoTransitInterfaces bool) (time.Time, ObservedTopologyRequest, []WireGuardTopologyNode, []WireGuardTopologyNode) {
	t.Helper()
	stamp := time.Unix(1800000000, 0).UTC()
	src, dst := netip.MustParseAddr("192.0.2.42"), netip.MustParseAddr("203.0.113.80")
	keyA, keyB, keyC := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	secondKey := strings.Repeat("d", 64)
	peer := func(key string, addr netip.Addr) domain.InventoryWireGuardPeer {
		return domain.InventoryWireGuardPeer{PublicKeyDigest: key, AllowedIPs: []netip.Prefix{netip.PrefixFrom(addr, 32)}, LastHandshakeUnix: stamp.Unix()}
	}
	a := signedWireGuardTopologyNode(t, stamp, "a", domain.InventoryLinuxNetlink, keyA, peer(keyB, dst))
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
	key := ed25519.NewKeyFromSeed([]byte(strings.Repeat(base.Signer.Scope.NodeID, ed25519.SeedSize)))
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

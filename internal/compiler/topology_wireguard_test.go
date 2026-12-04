package compiler

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"switchyard/internal/domain"
)

func TestDiscoverWireGuardTopologyLinksRequiresSignedConfirmedReciprocity(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	keyA, keyB, keyC, client := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64), strings.Repeat("d", 64)
	from := func(key string, age time.Duration, prefixes ...string) domain.InventoryWireGuardPeer {
		allowed := []netip.Prefix{}
		for _, raw := range prefixes {
			allowed = append(allowed, netip.MustParsePrefix(raw))
		}
		slices.SortFunc(allowed, domain.CompareInventoryWireGuardPrefix)
		return domain.InventoryWireGuardPeer{PublicKeyDigest: key, LastHandshakeUnix: now.Add(-age).Unix(), AllowedIPs: allowed}
	}
	a := signedWireGuardTopologyNode(t, now, "a", domain.InventoryLinuxNetlink, keyA, from(keyB, time.Second, "0.0.0.0/0", "::/0"), from(client, time.Second, "192.0.2.7/32"))
	b := signedWireGuardTopologyNode(t, now, "b", domain.InventoryOpenWrtNetifd, keyB, from(keyA, time.Minute, "198.51.100.0/24", "2001:db8:100::/56"), from(keyC, time.Second, "203.0.113.0/24"))
	c := signedWireGuardTopologyNode(t, now, "c", domain.InventoryOPNsenseConfigd, keyC, from(keyB, time.Second, "192.0.2.0/24"))
	links, err := DiscoverWireGuardTopologyLinks("authority", "tenant", domain.PathIPv4, now, []WireGuardTopologyNode{c, a, b})
	if err != nil || len(links) != 2 {
		t.Fatalf("reciprocity should produce A↔B and B↔C: links=%+v error=%v", links, err)
	}
	ids := []string{links[0].ID, links[1].ID}
	both, err := DiscoverWireGuardTopologyLinks("authority", "tenant", domain.PathIPv4, now.Add(time.Second), []WireGuardTopologyNode{b, c, a})
	if err != nil || len(both) != 2 || both[0].ID != ids[0] || both[1].ID != ids[1] {
		t.Fatalf("reordering catalogue inputs changed stable links: %+v %v", both, err)
	}
	ipv6, err := DiscoverWireGuardTopologyLinks("authority", "tenant", domain.PathIPv6, now, []WireGuardTopologyNode{a, b, c})
	if err != nil || len(ipv6) != 1 || ipv6[0].Peers[0].Local.Scope.NodeID != "a" || ipv6[0].Peers[1].Local.Scope.NodeID != "b" {
		t.Fatalf("only A and B support this address family: %+v %v", ipv6, err)
	}
	allowedA := []netip.Prefix{}
	for _, link := range links {
		for _, peer := range link.Peers {
			if peer.Local.Scope.NodeID == "a" {
				allowedA = peer.AllowedIPs
			}
		}
	}
	if !slices.ContainsFunc(allowedA, func(p netip.Prefix) bool { return p.Contains(netip.MustParseAddr("192.0.2.8")) }) ||
		slices.ContainsFunc(allowedA, func(p netip.Prefix) bool { return p.Contains(netip.MustParseAddr("192.0.2.7")) }) {
		t.Fatal("an independently owned more-specific AllowedIPs entry was not excluded from the tunnel link")
	}
	expiredB := signedWireGuardTopologyNode(t, now, "b", domain.InventoryOpenWrtNetifd, keyB, from(keyA, 4*time.Minute, "198.51.100.0/24"))
	unconfirmedC := c
	unconfirmedC.Catalog.InterfaceIdentities = nil
	duplicate := signedWireGuardTopologyNode(t, now, "d", domain.InventoryLinuxNetlink, keyB, from(keyA, time.Minute, "198.51.100.0/24"))
	tamperedB := b
	unauthenticated := *tamperedB.Catalog.Observations[0].LastObservation
	unauthenticated.Observation.Sequence++
	tamperedB.Catalog.Observations = []domain.InventoryObservationView{{Freshness: domain.InventoryFresh, LastObservation: &unauthenticated}}
	for _, scenario := range []struct {
		name    string
		nodes   []WireGuardTopologyNode
		want    int
		wantErr bool
	}{
		{"unregistered remote", []WireGuardTopologyNode{a}, 0, false},
		{"expired handshake", []WireGuardTopologyNode{a, expiredB}, 0, false},
		{"unconfirmed interface", []WireGuardTopologyNode{a, b, unconfirmedC}, 1, false},
		{"same WireGuard key on two nodes", []WireGuardTopologyNode{a, b, c, duplicate}, 0, false},
		{"invalid observation signature", []WireGuardTopologyNode{a, tamperedB}, 0, true},
		{"observation expired after read", []WireGuardTopologyNode{a, b}, 0, false},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			snapshot := now
			if scenario.name == "observation expired after read" {
				snapshot = now.Add(3 * time.Minute)
			}
			discovered, err := DiscoverWireGuardTopologyLinks("authority", "tenant", domain.PathIPv4, snapshot, scenario.nodes)
			if (err != nil) != scenario.wantErr || len(discovered) != scenario.want {
				t.Fatalf("unexpected edges: got %+v error %v", discovered, err)
			}
		})
	}
	// Link discovery makes no choice without an independently proven route,
	// source classifier and return candidate.
	request := newTopologyFixture(domain.PathIPv4).request
	request.Links, request.SnapshotTime = links, now
	if _, err := PlanTopologyPath(request); err == nil {
		t.Fatal("a pair of handshakes cannot replace forwarding and return proofs")
	}
}

func signedWireGuardTopologyNode(t *testing.T, now time.Time, name string, source domain.InventorySourceKind, wgKey string, peers ...domain.InventoryWireGuardPeer) WireGuardTopologyNode {
	t.Helper()
	return signedWireGuardTopologyNodeForScope(t, now, name, name, source, wgKey, peers...)
}

func signedWireGuardTopologyNodeForScope(t *testing.T, now time.Time, name, nodeID string, source domain.InventorySourceKind, wgKey string, peers ...domain.InventoryWireGuardPeer) WireGuardTopologyNode {
	t.Helper()
	private := ed25519.NewKeyFromSeed([]byte(strings.Repeat(name, ed25519.SeedSize)))
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: nodeID, NamespaceID: "root"}
	ref := domain.InventoryInterfaceReference{
		Scope:  domain.InventoryObservationScope{NodeRecoveryScope: scope, IngressPointID: "inside"},
		Source: domain.InventorySource{Kind: source, NativeKey: "native"}, InterfaceID: "interface-" + name,
	}
	slices.SortFunc(peers, func(a, b domain.InventoryWireGuardPeer) int {
		return strings.Compare(a.PublicKeyDigest, b.PublicKeyDigest)
	})
	snapshot := domain.InventorySnapshot{NativeVersion: "test", Complete: true, Visibility: domain.SubjectVisibilityUnknown,
		Interfaces: []domain.InventoryInterface{{
			InterfaceID: ref.InterfaceID, NativeName: "wg-" + name, NativeConfigID: "config-" + name, Identity: domain.InventoryInterfaceKnown,
			AddressFamilies: []string{"ipv4", "ipv6"}, MTU: 1412, Link: domain.InventoryLinkUnknown,
			WireGuard: &domain.InventoryWireGuardInterface{LocalKeyDigest: wgKey, Peers: peers},
		}},
	}
	digest, err := snapshot.Hash()
	if err != nil {
		t.Fatal(err)
	}
	observation := domain.InventoryObservation{
		SchemaVersion: domain.InventoryObservationVersion, AuthorityID: "authority", AuthorityEpoch: "epoch", AuthorityGeneration: 7,
		Scope: ref.Scope, Source: ref.Source, BootID: uuid.NewString(), Sequence: 1,
		ObservedAt: now.Format(time.RFC3339Nano), SnapshotHash: digest, Snapshot: snapshot,
	}
	proof, err := domain.SignInventoryObservation(observation, private)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(proof)
	confirmation, err := domain.BuildInventoryInterfaceConfirmation(domain.InventoryConfirmationRequest{
		Reference: ref, OperationID: "confirm", ObservationSHA256: policyDigest(raw),
	}, proof, "administrator", 1, now)
	if err != nil {
		t.Fatal(err)
	}
	return WireGuardTopologyNode{
		Signer: domain.NodeRecoverySigner{Scope: scope, PublicKey: base64.RawURLEncoding.EncodeToString(private.Public().(ed25519.PublicKey))},
		Catalog: domain.InventoryCatalogView{Complete: true, AuthorityEpoch: observation.AuthorityEpoch, AuthorityGeneration: observation.AuthorityGeneration,
			Observations: []domain.InventoryObservationView{{Freshness: domain.InventoryFresh, LastObservation: &proof}},
			InterfaceIdentities: map[string]domain.InventoryInterfaceIdentityView{ref.Digest(): {
				State: domain.InventoryIdentityConfirmed, Confirmation: &confirmation,
			}},
		},
	}
}

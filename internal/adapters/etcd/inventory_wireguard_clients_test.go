package etcd

import (
	"bytes"
	"encoding/base64"
	"net/netip"
	"testing"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"

	"switchyard/internal/domain"
	"switchyard/internal/inventory"
)

func TestWireGuardClientDiscoveryKeepsClientsOnTheTransitInterface(t *testing.T) {
	key := func(b byte) (string, string) {
		t.Helper()
		raw := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))
		digest, err := inventory.WireGuardKeyDigest(raw)
		if err != nil {
			t.Fatal(err)
		}
		return raw, digest
	}
	_, local := key(1)
	transitKey, transit := key(2)
	clientKey, ordinary := key(3)
	o := domain.InventoryObservation{
		Scope: domain.InventoryObservationScope{NodeRecoveryScope: domain.NodeRecoveryScope{NodeID: "router"}},
		Snapshot: domain.InventorySnapshot{Interfaces: []domain.InventoryInterface{{InterfaceID: "wg",
			WireGuard: &domain.InventoryWireGuardInterface{LocalKeyDigest: local, Peers: []domain.InventoryWireGuardPeer{
				{PublicKeyDigest: transit, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}},
				{PublicKeyDigest: ordinary, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("192.0.2.2/32")}},
			}}}}},
	}
	census := wireGuardCensus{
		{transit, local}:  {"relay": true},
		{ordinary, local}: {"router": true},
	}
	known := domain.InventoryClient{InterfaceID: "wg", Kind: "wireguard", LocalKey: transitKey}
	device := domain.InventoryClient{InterfaceID: "wg", Kind: "wireguard", LocalKey: clientKey}
	if !census.isTransit(o, known) || census.isTransit(o, device) || census.isTransit(o, domain.InventoryClient{InterfaceID: "lan", Kind: "wireguard", LocalKey: transitKey}) {
		t.Fatal("only a reciprocal peer on another node and the observed interface should be classified as transit")
	}
	o.BootID = "541da690-f61e-4b35-8a67-138b32ff8bc9"
	boot := inventoryNodeBootRecord{inventoryBootRecord: inventoryBootRecord{BootID: o.BootID}, FirstObservedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	before := projectWireGuardCensus(o, domain.NodeRecoverySigner{}, boot)
	o.Snapshot.Interfaces[0].WireGuard.Peers[0].LastHandshakeUnix++
	after := projectWireGuardCensus(o, domain.NodeRecoverySigner{}, boot)
	if !bytes.Equal(before, after) {
		t.Fatal("refreshing handshakes must not change the classification index")
	}

	relay := o
	relay.Scope = domain.InventoryObservationScope{NodeRecoveryScope: domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "relay", NamespaceID: "root"}, IngressPointID: "main"}
	relay.Source = domain.InventorySource{Kind: domain.InventoryLinuxNetlink, NativeKey: "root"}
	relay.AuthorityEpoch, relay.AuthorityGeneration = "epoch", 1
	relay.Snapshot.Interfaces = []domain.InventoryInterface{{InterfaceID: "wg",
		WireGuard: &domain.InventoryWireGuardInterface{LocalKeyDigest: transit, Peers: []domain.InventoryWireGuardPeer{{PublicKeyDigest: local}}}}}
	signer := domain.NodeRecoverySigner{Scope: relay.Scope.NodeRecoveryScope, PublicKey: "registered-signer"}
	s := &Store{root: "/switchyard", writer: &WriterFence{head: WriterHead{Epoch: "epoch", Generation: 1,
		RoutedSigners: []domain.NodeRecoverySigner{signer}}}}
	row := &mvccpb.KeyValue{CreateRevision: 1, ModRevision: 1, Value: projectWireGuardCensus(relay, signer, boot)}
	idx, err := s.wireGuardCensus("tenant", map[string]*mvccpb.KeyValue{wireGuardCensusKey(s.root, relay.Scope, relay.Source): row}, nil)
	if err != nil || !idx.isTransit(o, known) || idx.isTransit(o, device) {
		t.Fatalf("projected signed-wireguard census did not round-trip: %v", err)
	}
}

package etcd

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"testing"
	"time"

	"switchyard/internal/domain"
)

func TestVerifiedEgressTunnelPeerRequiresTheSelectedPeer(t *testing.T) {
	now := time.Unix(1000, 0)
	probe := "192.0.2.10"
	peer := func(prefix string, age time.Duration) domain.InventoryWireGuardPeer {
		return domain.InventoryWireGuardPeer{
			AllowedIPs:        []netip.Prefix{netip.MustParsePrefix(prefix)},
			LastHandshakeUnix: now.Add(-age).Unix(),
		}
	}
	tunnel := &domain.InventoryWireGuardInterface{
		Peers: []domain.InventoryWireGuardPeer{peer("192.0.2.0/24", time.Second), peer("192.0.2.10/32", 5*time.Minute)},
	}
	if verifiedEgressTunnelPeer(tunnel, probe, now) {
		t.Fatal("a recent handshake on a less specific peer cannot certify the next hop")
	}
	tunnel.Peers[1] = peer("192.0.2.10/32", time.Second)
	if !verifiedEgressTunnelPeer(tunnel, probe, now) {
		t.Fatal("the unique selected peer has a current handshake")
	}
	tunnel.Peers = append(tunnel.Peers, peer("192.0.2.10/32", time.Second))
	if verifiedEgressTunnelPeer(tunnel, probe, now) {
		t.Fatal("ambiguous AllowedIPs cannot certify the next hop")
	}
}

func TestVerifiedDevicePolicyTunnelClientPinsTheRegisteredPeer(t *testing.T) {
	now := time.Unix(1000, 0)
	first, other := [32]byte{1}, [32]byte{2}
	peerDigest := sha256.Sum256(first[:])
	address := netip.MustParsePrefix("192.0.2.10/32")
	tunnel := &domain.InventoryWireGuardInterface{
		Peers: []domain.InventoryWireGuardPeer{{
			PublicKeyDigest:   hex.EncodeToString(peerDigest[:]),
			AllowedIPs:        []netip.Prefix{address},
			LastHandshakeUnix: now.Add(-time.Second).Unix(),
		}},
	}
	device := domain.InventoryClient{Kind: "wireguard", LocalKey: base64.StdEncoding.EncodeToString(first[:])}
	if !verifiedDevicePolicyTunnelClient(tunnel, device, []netip.Prefix{address}, now) {
		t.Fatal("the registered device and recent tunnel peer own the address")
	}
	device.LocalKey = base64.StdEncoding.EncodeToString(other[:])
	if verifiedDevicePolicyTunnelClient(tunnel, device, []netip.Prefix{address}, now) {
		t.Fatal("a different registered device cannot use this peer's address")
	}
}

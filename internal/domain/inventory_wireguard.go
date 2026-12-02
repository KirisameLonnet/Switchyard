package domain

import (
	"cmp"
	"net/netip"
	"time"
)

const InventoryWireGuardHandshakeLifetime = 3 * time.Minute
const MaxInventoryWireGuardPrefixes = 4096

// InventoryWireGuardInterface is a native snapshot of the current allowed-IP
// table and peer handshake times. Key material stays on the node.
type InventoryWireGuardInterface struct {
	LocalKeyDigest string                   `json:"localPublicKeySha256"`
	Peers          []InventoryWireGuardPeer `json:"peers"`
}

type InventoryWireGuardPeer struct {
	PublicKeyDigest   string         `json:"peerPublicKeySha256"`
	AllowedIPs        []netip.Prefix `json:"allowedIps"`
	LastHandshakeUnix int64          `json:"lastHandshakeUnix"`
}

func (w *InventoryWireGuardInterface) valid() bool {
	if w == nil {
		return true
	}
	if !inventoryDigest(w.LocalKeyDigest) || w.Peers == nil || len(w.Peers) > MaxInventoryWireGuardPrefixes {
		return false
	}
	total := 0
	for n, peer := range w.Peers {
		total += len(peer.AllowedIPs)
		if !inventoryDigest(peer.PublicKeyDigest) || peer.PublicKeyDigest == w.LocalKeyDigest ||
			n > 0 && w.Peers[n-1].PublicKeyDigest >= peer.PublicKeyDigest || peer.LastHandshakeUnix < 0 ||
			peer.AllowedIPs == nil || total > MaxInventoryWireGuardPrefixes {
			return false
		}
		for i, p := range peer.AllowedIPs {
			if !p.IsValid() || p != p.Masked() || p.Addr().Is4In6() ||
				i > 0 && CompareInventoryWireGuardPrefix(peer.AllowedIPs[i-1], p) >= 0 {
				return false
			}
		}
	}
	return true
}

func (w *InventoryWireGuardInterface) handshakesAt(observedAt time.Time) bool {
	if w == nil {
		return true
	}
	for _, p := range w.Peers {
		if p.LastHandshakeUnix > observedAt.Add(2*time.Second).Unix() {
			return false
		}
	}
	return true
}

func CompareInventoryWireGuardPrefix(a, b netip.Prefix) int {
	return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
}

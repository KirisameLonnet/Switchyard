package openwrt

import (
	"crypto/tls"
	"net/netip"
)

// ManagementLoopbackNetwork marks a management path that stays on the local
// loopback and therefore never shares a data-plane interface.
const ManagementLoopbackNetwork = "loopback"

// ManagementPath pins the independently reachable TLS management endpoint
// and the native network that reaches it.
type ManagementPath struct {
	Network       string         `json:"networkInterface"`
	Source        netip.Addr     `json:"source"`
	Endpoint      netip.AddrPort `json:"endpoint"`
	TLSName       string         `json:"tlsName"`
	CAPEM         string         `json:"caPem"`
	PeerKeyDigest string         `json:"peerKeySha256"`
	// The enrolled runtime attaches its current credential in memory.
	ClientCertificate *tls.Certificate `json:"-"`
}

package openwrt

import "net/netip"

// ManagementPath pins the independently reachable TLS management endpoint
// and the native network that reaches it.
type ManagementPath struct {
	Network       string         `json:"networkInterface"`
	Source        netip.Addr     `json:"source"`
	Endpoint      netip.AddrPort `json:"endpoint"`
	TLSName       string         `json:"tlsName"`
	CAPEM         string         `json:"caPem"`
	PeerKeyDigest string         `json:"peerKeySha256"`
}

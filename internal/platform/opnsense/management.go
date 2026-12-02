package opnsense

import (
	"crypto/tls"
	"net/netip"
)

// ManagementPath pins a separate TLS endpoint and the local device used to
// reach it. It is supplied by the operator outside a compiled traffic plan.
type ManagementPath struct {
	Device        string         `json:"device"`
	Source        netip.Addr     `json:"source"`
	Endpoint      netip.AddrPort `json:"endpoint"`
	TLSName       string         `json:"tlsName"`
	CAPEM         string         `json:"caPem"`
	PeerKeyDigest string         `json:"peerKeySha256"`
	// The enrolled runtime supplies the current credential in memory.
	ClientCertificate *tls.Certificate `json:"-"`
}

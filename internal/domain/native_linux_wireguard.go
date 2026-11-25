package domain

import "net/netip"

// LinuxWireGuardPeer identifies the observed native interface and its
// existing reciprocal peer. Only public key digests are carried.
type LinuxWireGuardPeer struct {
	Interface      string         `json:"interface"`
	LocalKeyDigest string         `json:"localPublicKeySha256"`
	PeerKeyDigest  string         `json:"peerPublicKeySha256"`
	Endpoint       netip.AddrPort `json:"endpoint"`
	MTU            uint32         `json:"mtu"`
	AllowedIPs     []netip.Prefix `json:"allowedIps"`
}

// LinuxWireGuardPath binds reciprocal native observations and the route
// protocol of the exact device route selected on the local node.
type LinuxWireGuardPath struct {
	Local         LinuxWireGuardPeer `json:"local"`
	Remote        LinuxWireGuardPeer `json:"remote"`
	RouteProtocol string             `json:"routeProtocol"`
}

func (p LinuxWireGuardPath) Valid() bool {
	return validLinuxWireGuardPeer(p.Local) && validLinuxWireGuardPeer(p.Remote) &&
		p.Local.LocalKeyDigest == p.Remote.PeerKeyDigest && p.Local.PeerKeyDigest == p.Remote.LocalKeyDigest &&
		(p.RouteProtocol == "bird" || p.RouteProtocol == "static")
}

func validLinuxWireGuardPeer(p LinuxWireGuardPeer) bool {
	if p.Interface == "" || !proofDigest(p.LocalKeyDigest) || !proofDigest(p.PeerKeyDigest) || p.LocalKeyDigest == p.PeerKeyDigest ||
		!p.Endpoint.Addr().IsGlobalUnicast() || p.Endpoint.Addr().Is4In6() || p.Endpoint.Addr().Zone() != "" ||
		p.Endpoint.Port() == 0 || p.MTU < 1280 || p.MTU > 65535 || len(p.AllowedIPs) == 0 || len(p.AllowedIPs) > 4096 {
		return false
	}
	for i, prefix := range p.AllowedIPs {
		if !prefix.IsValid() || prefix != prefix.Masked() || prefix.Addr().Is4In6() || prefix.Addr().Zone() != "" {
			return false
		}
		if i > 0 {
			previous := p.AllowedIPs[i-1]
			order := previous.Addr().Compare(prefix.Addr())
			if order > 0 || order == 0 && previous.Bits() >= prefix.Bits() {
				return false
			}
		}
	}
	return true
}

package domain

import "net/netip"

const OPNsenseReturnRouteSchema = "switchyard.opnsense-return-route.v2"

// OPNsenseReturnRoute describes the FIB-0 selection for a single reply
// destination. For a routed reply the next hop must itself be attached to
// the same device. A local observation does not prove delivery beyond it.
type OPNsenseReturnRoute struct {
	SchemaVersion string       `json:"schemaVersion"`
	FIB           uint32       `json:"fib"`
	Destination   netip.Addr   `json:"destination"`
	Device        string       `json:"device"`
	Prefix        netip.Prefix `json:"prefix"`
	Gateway       netip.Addr   `json:"gateway"`
	GatewayPrefix netip.Prefix `json:"gatewayPrefix"`
}

func (r OPNsenseReturnRoute) Valid() bool {
	if r.SchemaVersion != OPNsenseReturnRouteSchema || r.FIB != 0 || !opnsenseNativeID.MatchString(r.Device) ||
		!validOPNsenseReturnAddress(r.Destination) || r.Prefix != r.Prefix.Masked() || !r.Prefix.Contains(r.Destination) {
		return false
	}
	if !r.Gateway.IsValid() {
		return r.Prefix.Bits() > 0 && !r.GatewayPrefix.IsValid()
	}
	return r.Gateway != r.Destination && validOPNsenseReturnAddress(r.Gateway) &&
		r.Gateway.BitLen() == r.Destination.BitLen() && r.GatewayPrefix.Bits() > 0 &&
		r.GatewayPrefix == r.GatewayPrefix.Masked() && r.GatewayPrefix.Contains(r.Gateway)
}

func validOPNsenseReturnAddress(addr netip.Addr) bool {
	return validOPNsenseAddress(addr, "inet") || validOPNsenseAddress(addr, "inet6")
}

//go:build linux

package linuxroute

import (
	"encoding/json"
	"errors"
	"net/netip"

	"golang.org/x/sys/unix"

	"switchyard/internal/inventory"
)

var ErrPathRange = errors.New("leased BIRD path does not cover the destination range")

// DestinationBound distinguishes an omitted bound from malformed JSON.
type DestinationBound struct{ netip.Addr }

func (end *DestinationBound) UnmarshalJSON(raw []byte) error {
	var address netip.Addr
	if json.Unmarshal(raw, &address) != nil || !address.IsValid() {
		return ErrScope
	}
	end.Addr = address
	return nil
}

// stableBIRDRange requires the exact default in the leased table and rules out
// any more specific destination route that could change its selection. Local
// destinations bypass the dedicated mark table and also invalidate the range.
func stableBIRDRange(routes []inventory.LocalRoute, from, through netip.Addr, least inventory.LocalRoute) bool {
	defaults := 0
	for _, route := range routes {
		if route.Family != least.Family || route.Table != least.Table && route.Table != unix.RT_TABLE_LOCAL {
			continue
		}
		if !route.Destination.IsValid() || route.Destination.Addr().BitLen() != from.BitLen() {
			return false
		}
		if !prefixIntersectsRange(route.Destination, from, through) {
			continue
		}
		if route.Table == unix.RT_TABLE_LOCAL || route.Destination.Bits() != 0 || route.Unsupported ||
			route.Type != unix.RTN_UNICAST || route.Protocol != unix.RTPROT_BIRD ||
			route.Gateway != least.Gateway || route.OutputIfIndex != least.OutputIfIndex {
			return false
		}
		defaults++
	}
	return defaults == 1
}

func prefixIntersectsRange(prefix netip.Prefix, first, last netip.Addr) bool {
	// A canonical prefix intersects the range if it covers the start, or
	// starts inside the range. Both alternatives avoid computing a wide end.
	start := prefix.Addr()
	return prefix.Contains(first) || start.Compare(first) >= 0 && start.Compare(last) <= 0
}

var specialDestinationRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/3"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("::ffff:0:0/96"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

func validDestinationRange(first, last netip.Addr) bool {
	if !last.IsGlobalUnicast() || last.Is4In6() || last.Zone() != "" || last.BitLen() != first.BitLen() || last.Compare(first) < 0 {
		return false
	}
	for _, prefix := range specialDestinationRanges {
		if prefix.Addr().BitLen() == first.BitLen() && prefixIntersectsRange(prefix, first, last) {
			return false
		}
	}
	return true
}

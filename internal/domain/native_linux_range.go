package domain

import "net/netip"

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

// ValidLinuxDestinationRange checks the entire interval against address ranges
// that cannot be lowered to an ordinary Linux unicast path.
func ValidLinuxDestinationRange(first, last netip.Addr) bool {
	if !first.IsGlobalUnicast() || first.Is4In6() || first.Zone() != "" ||
		!last.IsGlobalUnicast() || last.Is4In6() || last.Zone() != "" || last.BitLen() != first.BitLen() || last.Compare(first) < 0 {
		return false
	}
	for _, prefix := range specialDestinationRanges {
		start := prefix.Addr()
		if start.BitLen() == first.BitLen() && (prefix.Contains(first) || start.Compare(first) >= 0 && start.Compare(last) <= 0) {
			return false
		}
	}
	return true
}

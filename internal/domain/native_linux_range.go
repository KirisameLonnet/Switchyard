package domain

import (
	"net/netip"
	"slices"
)

var specialUnicastRanges = []netip.Prefix{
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

type LinuxAddressInterval struct{ First, Last netip.Addr }

// SplitLinuxUnicastRange excludes the same special space rejected by native
// route proofs. A global policy can cover ordinary unicast without inventing
// a route for loopback, multicast, unspecified or link-local destinations.
func SplitLinuxUnicastRange(first, last netip.Addr, excludedPrefixes ...netip.Prefix) []LinuxAddressInterval {
	if !first.IsValid() || !last.IsValid() || first.BitLen() != last.BitLen() || first.Compare(last) > 0 || first.Is4In6() || last.Is4In6() || first.Zone() != "" || last.Zone() != "" {
		return nil
	}
	result := []LinuxAddressInterval{{first, last}}
	for _, excluded := range append(slices.Clone(specialUnicastRanges), excludedPrefixes...) {
		if excluded.Addr().BitLen() != first.BitLen() {
			continue
		}
		start, end := excluded.Addr(), LastPrefixAddress(excluded)
		next := []LinuxAddressInterval{}
		for _, interval := range result {
			if end.Compare(interval.First) < 0 || start.Compare(interval.Last) > 0 {
				next = append(next, interval)
				continue
			}
			if interval.First.Compare(start) < 0 {
				next = append(next, LinuxAddressInterval{interval.First, start.Prev()})
			}
			if interval.Last.Compare(end) > 0 {
				next = append(next, LinuxAddressInterval{end.Next(), interval.Last})
			}
		}
		result = next
	}
	return slices.DeleteFunc(result, func(v LinuxAddressInterval) bool { return !ValidLinuxUnicastRange(v.First, v.Last) })
}

// ValidLinuxUnicastRange checks the entire interval against address ranges
// that cannot be lowered to an ordinary Linux unicast path.
func ValidLinuxUnicastRange(first, last netip.Addr) bool {
	if !first.IsGlobalUnicast() || first.Is4In6() || first.Zone() != "" ||
		!last.IsGlobalUnicast() || last.Is4In6() || last.Zone() != "" || last.BitLen() != first.BitLen() || last.Compare(first) < 0 {
		return false
	}
	for _, prefix := range specialUnicastRanges {
		start := prefix.Addr()
		if start.BitLen() == first.BitLen() && (prefix.Contains(first) || start.Compare(first) >= 0 && start.Compare(last) <= 0) {
			return false
		}
	}
	return true
}

// LastPrefixAddress returns the inclusive end of a valid prefix.
func LastPrefixAddress(prefix netip.Prefix) netip.Addr {
	if !prefix.IsValid() {
		return netip.Addr{}
	}
	address := prefix.Addr()
	bits := address.AsSlice()
	for bit := prefix.Bits(); bit < address.BitLen(); bit++ {
		bits[bit/8] |= 1 << (7 - bit%8)
	}
	last, _ := netip.AddrFromSlice(bits)
	return last
}

// PrefixesCoverAddressRange tests the union of canonical prefixes for holes.
func PrefixesCoverAddressRange(prefixes []netip.Prefix, first, last netip.Addr) bool {
	if !first.IsValid() || first.BitLen() != last.BitLen() || first.Compare(last) > 0 {
		return false
	}
	matching := make([]netip.Prefix, 0, len(prefixes))
	for _, prefix := range prefixes {
		address := prefix.Addr()
		if prefix.IsValid() && prefix == prefix.Masked() && address.BitLen() == first.BitLen() &&
			!address.Is4In6() && (prefix.Contains(first) || address.Compare(first) >= 0 && address.Compare(last) <= 0) {
			matching = append(matching, prefix)
		}
	}
	slices.SortFunc(matching, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	cursor := first
	for _, prefix := range matching {
		if prefix.Addr().Compare(cursor) > 0 {
			break
		}
		end := LastPrefixAddress(prefix)
		if end.Compare(last) >= 0 {
			return true
		}
		if end.Compare(cursor) >= 0 {
			cursor = end.Next()
		}
	}
	return false
}

//go:build linux

package linuxroute

import (
	"errors"
	"net/netip"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
	"switchyard/internal/inventory"
)

var ErrPathRange = errors.New("leased BIRD path does not cover the destination range")
var ErrWireGuardRange = errors.New("leased WireGuard path does not cover the destination range")

type DestinationBound = domain.NativeDestinationBound

// stableBIRDRange requires the exact default in the leased table and rules out
// any more specific destination route that could change its selection. Local
// destinations bypass the dedicated mark table and also invalidate the range.
func stableBIRDRange(routes []inventory.LocalRoute, from, through netip.Addr, least inventory.LocalRoute) bool {
	return stableGatewayRange(routes, from, through, least, unix.RTPROT_BIRD)
}

func stableGatewayRange(routes []inventory.LocalRoute, from, through netip.Addr, least inventory.LocalRoute, protocol uint8) bool {
	return stableGatewayMatch(routes, from.BitLen(), least, protocol, func(dest netip.Prefix) bool {
		return prefixIntersectsRange(dest, from, through)
	}, nil)
}

func stableGatewayRangeWithLocalIfs(routes []inventory.LocalRoute, from, through netip.Addr, least inventory.LocalRoute, protocol uint8, nonLoopbackIfs map[uint32]bool) bool {
	bits := from.BitLen()
	return stableGatewayMatch(routes, bits, least, protocol, func(dest netip.Prefix) bool {
		return prefixIntersectsRange(dest, from, through)
	}, func(route inventory.LocalRoute) bool {
		return from != through && isLocalHostInterfaceRoute(route, bits, nonLoopbackIfs) &&
			route.Destination.Addr() != from && route.Destination.Addr() != through
	})
}

func stableGatewayPrefixes(routes []inventory.LocalRoute, prefixes []netip.Prefix, least inventory.LocalRoute, protocol uint8, nonLoopbackIfs map[uint32]bool) bool {
	if len(prefixes) == 0 {
		return false
	}
	bits := prefixes[0].Addr().BitLen()
	return stableGatewayMatch(routes, bits, least, protocol, func(dest netip.Prefix) bool {
		for _, p := range prefixes {
			if p.Overlaps(dest) {
				return true
			}
		}
		return false
	}, func(route inventory.LocalRoute) bool {
		if !isLocalHostInterfaceRoute(route, bits, nonLoopbackIfs) {
			return false
		}
		// Never exempt an exact single-host destination that targets the
		// router's own address; only ignore a /32 or /128 host entry strictly
		// contained within a broader prefix (e.g. a dynamic PPPoE/DHCP WAN IP
		// falling inside a public-internet or country-IP interval set).
		for _, p := range prefixes {
			if p.Overlaps(route.Destination) && p.Bits() == bits {
				return false
			}
		}
		return true
	})
}

// isLocalHostInterfaceRoute reports whether route is a kernel-installed local
// delivery host entry (/32 or /128) for one of the router's own non-loopback
// interface addresses. Such an entry delivers traffic addressed to the router
// itself to local INPUT rather than forwarding it out any egress, so it cannot
// divert or leak forwarded traffic covered by a broader destination prefix.
func isLocalHostInterfaceRoute(route inventory.LocalRoute, bits int, nonLoopbackIfs map[uint32]bool) bool {
	if route.Table != unix.RT_TABLE_LOCAL || route.Type != unix.RTN_LOCAL ||
		route.Protocol != unix.RTPROT_KERNEL || route.Gateway.IsValid() ||
		route.Destination.Bits() != bits || !nonLoopbackIfs[route.OutputIfIndex] {
		return false
	}
	if bits == 32 {
		return route.Scope == unix.RT_SCOPE_HOST
	}
	return route.Scope == unix.RT_SCOPE_UNIVERSE || route.Scope == unix.RT_SCOPE_HOST
}

func stableGatewayMatch(routes []inventory.LocalRoute, bits int, least inventory.LocalRoute, protocol uint8, intersects func(netip.Prefix) bool, allowLocal func(inventory.LocalRoute) bool) bool {
	defaults := 0
	for _, route := range routes {
		if route.Family != least.Family || route.Table != least.Table && route.Table != unix.RT_TABLE_LOCAL {
			continue
		}
		if !route.Destination.IsValid() || route.Destination.Addr().BitLen() != bits {
			return false
		}
		if !intersects(route.Destination) {
			continue
		}
		if route.Table == unix.RT_TABLE_LOCAL {
			if allowLocal != nil && allowLocal(route) {
				continue
			}
			return false
		}
		if route.Destination.Bits() != 0 || route.Unsupported ||
			route.Type != unix.RTN_UNICAST || route.Protocol != protocol ||
			route.Gateway != least.Gateway || route.OutputIfIndex != least.OutputIfIndex {
			return false
		}
		defaults++
	}
	return defaults == 1
}

// stableWireGuardRange permits a single frozen direct route over the entire
// class. More-specific routes and local destinations cannot share its proof.
func stableWireGuardRange(routes []inventory.LocalRoute, first, last netip.Addr, selected inventory.LocalRoute) bool {
	if !selected.Destination.Contains(first) || !selected.Destination.Contains(last) || selected.Gateway.IsValid() {
		return false
	}
	matches := 0
	for _, route := range routes {
		if route.Family != selected.Family || route.Table != selected.Table && route.Table != unix.RT_TABLE_LOCAL {
			continue
		}
		if !route.Destination.IsValid() || route.Destination.Addr().BitLen() != first.BitLen() {
			return false
		}
		if !prefixIntersectsRange(route.Destination, first, last) {
			continue
		}
		if route.Table == unix.RT_TABLE_LOCAL {
			return false
		}
		if route.Destination.Bits() < selected.Destination.Bits() {
			continue
		}
		if route.Destination != selected.Destination || route.Unsupported || route.Type != unix.RTN_UNICAST ||
			route.Protocol != selected.Protocol || route.OutputIfIndex != selected.OutputIfIndex ||
			route.Scope != selected.Scope || route.Gateway.IsValid() {
			return false
		}
		matches++
	}
	return matches == 1
}

func prefixIntersectsRange(prefix netip.Prefix, first, last netip.Addr) bool {
	// A canonical prefix intersects the range if it covers the start, or
	// starts inside the range. Both alternatives avoid computing a wide end.
	start := prefix.Addr()
	return prefix.Contains(first) || start.Compare(first) >= 0 && start.Compare(last) <= 0
}

// stableReturnRoute proves that changing the remote source cannot change the
// return route across the managed address bounds. The caller already established
// that this family's RPDB has only unconditional and mark predicates.
func stableReturnRoute(routes []inventory.LocalRoute, rules []inventory.LinuxRuleObservation, first, last netip.Addr, selected inventory.LocalRoute) bool {
	if !selected.Destination.Contains(first) || !selected.Destination.Contains(last) {
		return false
	}
	tables := make(map[uint32]bool)
	for _, rule := range rules {
		if rule.Family == selected.Family && rule.Action == "lookup" && rule.Table != nil &&
			(rule.Selector == "any" || rule.MarkValue != nil && rule.MarkMask != nil && *rule.MarkValue&*rule.MarkMask == 0) {
			tables[*rule.Table] = true
		}
	}
	matches := 0
	for _, route := range routes {
		if selected.Family != route.Family || !tables[route.Table] || !prefixIntersectsRange(route.Destination, first, last) {
			continue
		}
		if route.Unsupported || route.Table != selected.Table {
			return false
		}
		if route.Destination.Bits() < selected.Destination.Bits() {
			continue
		}
		if route.Destination != selected.Destination || route.Type != unix.RTN_UNICAST || route.Gateway != selected.Gateway ||
			route.OutputIfIndex != selected.OutputIfIndex || route.Protocol != selected.Protocol || route.Scope != selected.Scope {
			return false
		}
		matches++
	}
	return matches == 1
}

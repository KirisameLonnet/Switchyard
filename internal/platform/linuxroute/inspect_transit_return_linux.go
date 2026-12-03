//go:build linux

package linuxroute

import (
	"context"
	"net/netip"
	"os"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
	"switchyard/internal/inventory"
)

type transitReturnState struct {
	Path    domain.LinuxTransitReturnPath
	Route   returnRouteState
	Gateway *inventory.LocalRoute `json:",omitempty"`
}

func inspectTransitReturn(ctx context.Context, table uint32, path domain.LinuxTransitReturnPath,
	from, to inventory.LocalInterfaceObservation, rules []inventory.LinuxRuleObservation, routes []inventory.LocalRoute,
) (transitReturnState, error) {
	var empty transitReturnState
	packet := path.Packet
	requiredMTU := int(packet.Length)
	if path.State.Family == domain.PathIPv6 {
		requiredMTU = max(requiredMTU, 1280)
	}
	if !from.AdminUp || !to.AdminUp || !from.RunningFlag || !to.RunningFlag || from.IfIndex <= 0 || to.IfIndex <= 0 ||
		from.IfIndex == to.IfIndex || from.MTU < requiredMTU || to.MTU < requiredMTU {
		return empty, ErrScope
	}
	family := string(path.State.Family)
	if !transitForwardingEnabled(family, from.Name) || !returnRulesIndependentOfTransport(rules, family, from.Name) {
		return empty, ErrReturnPath
	}
	fib, err := inventory.QueryLocalFIB(ctx, inventory.LocalFIBQuery{Source: packet.Source, Destination: packet.Destination,
		IngressIfIndex: uint32(from.IfIndex), ExpectedTable: table, ExpectedIfIndex: uint32(to.IfIndex)})
	if err != nil || fib.Status != inventory.LocalFIBMatch || fib.Route.Destination != path.Prefix || fib.Route.Gateway != path.Gateway ||
		!stableReturnRoute(routes, rules, packet.Destination, packet.Destination, fib.Route) ||
		slices.ContainsFunc(routes, func(route inventory.LocalRoute) bool {
			return route.Family == family && route.Table == unix.RT_TABLE_LOCAL && route.Destination.Contains(packet.Destination)
		}) {
		return empty, ErrReturnPath
	}
	result := transitReturnState{Path: path, Route: returnRouteState{From: from, To: to, FIB: fib.Route}}
	if path.Gateway.IsValid() {
		adjacency, ok := exactTransitGateway(routes, fib.Route, path.Gateway, path.ConnectedPrefix)
		if !ok {
			return empty, ErrReturnPath
		}
		result.Gateway = &adjacency
	}
	return result, nil
}

func exactTransitGateway(routes []inventory.LocalRoute, selected inventory.LocalRoute, gateway netip.Addr, prefix netip.Prefix) (inventory.LocalRoute, bool) {
	var adjacent inventory.LocalRoute
	for _, route := range routes {
		if route.Family != selected.Family || !route.Destination.Contains(gateway) ||
			route.Table != selected.Table && route.Table != unix.RT_TABLE_LOCAL {
			continue
		}
		// A link-local next hop is scoped to its selected output device.
		// The same address or prefix on another interface is a different
		// native scope, including entries in the local-address table.
		if gateway.IsLinkLocalUnicast() && route.OutputIfIndex != selected.OutputIfIndex {
			continue
		}
		if route.Table == unix.RT_TABLE_LOCAL {
			return inventory.LocalRoute{}, false
		}
		if route.Destination.Bits() < prefix.Bits() {
			continue
		}
		if adjacent.Destination.IsValid() || route.Destination != prefix || route.Unsupported || route.Type != unix.RTN_UNICAST ||
			route.Gateway.IsValid() || route.OutputIfIndex != selected.OutputIfIndex {
			return inventory.LocalRoute{}, false
		}
		adjacent = route
	}
	return adjacent, adjacent.Destination.IsValid()
}

// Both the namespace-wide forwarding toggle and the actual incoming device
// must accept routing for this family.
func transitForwardingEnabled(family, ingress string) bool {
	base := "/proc/sys/net/" + family
	global := base + "/conf/all/forwarding"
	if family == "ipv4" {
		global = base + "/ip_forward"
	}
	for _, file := range []string{global, base + "/conf/" + ingress + "/forwarding"} {
		data, err := os.ReadFile(file)
		if err != nil || strings.TrimSpace(string(data)) != "1" {
			return false
		}
	}
	return true
}

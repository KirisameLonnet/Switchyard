//go:build linux

package linuxroute

import (
	"context"
	"errors"
	"net/netip"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
	"switchyard/internal/inventory"
)

var ErrMeshLease = errors.New("the owned mesh routing slot could not be verified")

func queryOwnedMeshRoute(ctx context.Context, lease Lease, packet Packet, ingress, egress uint32) (inventory.LocalRoute, bool) {
	query := inventory.LocalFIBQuery{Source: packet.Source, Destination: packet.Destination, Mark: lease.Mark,
		IngressIfIndex: ingress, ExpectedTable: lease.Table, ExpectedIfIndex: egress}
	result, err := inventory.QueryLocalFIB(ctx, query)
	route := result.Route
	return route, err == nil && result.Status == inventory.LocalFIBMatch &&
		route.Protocol == domain.LinuxMeshRouteProtocol && !route.Unsupported &&
		route.Destination == netip.PrefixFrom(packet.Destination, packet.Destination.BitLen()) && route.Gateway == packet.Gateway
}

func stableOwnedMeshRoute(routes []inventory.LocalRoute, first, last netip.Addr, chosen inventory.LocalRoute) bool {
	if first != last {
		return false
	}
	matches := 0
	for _, route := range routes {
		if route.Family != chosen.Family || route.Table != chosen.Table && route.Table != unix.RT_TABLE_LOCAL {
			continue
		}
		if !route.Destination.IsValid() {
			return false
		}
		if !route.Destination.Contains(first) {
			continue
		}
		if route.Table != chosen.Table || route.Unsupported || route.Type != unix.RTN_UNICAST ||
			route.Protocol != domain.LinuxMeshRouteProtocol || route.Destination != chosen.Destination ||
			route.Gateway != chosen.Gateway || route.OutputIfIndex != chosen.OutputIfIndex {
			return false
		}
		matches++
	}
	return matches == 1
}

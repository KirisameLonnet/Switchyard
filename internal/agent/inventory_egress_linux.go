//go:build linux

package agent

import (
	"slices"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
	"switchyard/internal/inventory"
)

func projectLinuxInventoryEgress(interfaces []NativeInventoryInterface, routes []inventory.LocalRoute) {
	type routeKey struct {
		family string
		table  uint32
		metric uint32
	}
	byIndex := make(map[uint32]*domain.InventoryInterface, len(interfaces))
	for i := range interfaces {
		byIndex[interfaces[i].kernelIndex] = &interfaces[i].Interface
	}
	count := map[routeKey]int{}
	paths := map[routeKey]domain.InventoryEgressPath{}
	indices := map[routeKey]uint32{}
	for _, route := range routes {
		if route.Destination.Bits() != 0 || route.Table == unix.RT_TABLE_UNSPEC || route.Table == unix.RT_TABLE_LOCAL {
			continue
		}
		key := routeKey{family: route.Family, table: route.Table}
		if route.Metric != nil {
			key.metric = *route.Metric
		}
		count[key]++
		iface := byIndex[route.OutputIfIndex]
		if route.Unsupported || route.Type != unix.RTN_UNICAST || iface == nil || iface.Link == domain.InventoryLinkDown || !slices.Contains(iface.AddressFamilies, route.Family) {
			continue
		}
		path := domain.InventoryEgressPath{Family: route.Family, NativeDevice: iface.NativeName, RoutingTable: route.Table, Metric: route.Metric}
		if route.Gateway.IsValid() {
			path.Gateway = route.Gateway.String()
		}
		if path.Valid() {
			paths[key], indices[key] = path, route.OutputIfIndex
		}
	}
	for key, path := range paths {
		if count[key] == 1 {
			iface := byIndex[indices[key]]
			iface.EgressPaths = append(iface.EgressPaths, path)
		}
	}
	for i := range interfaces {
		iface := &interfaces[i].Interface
		if len(iface.EgressPaths) > 64 {
			iface.EgressPaths = nil
		}
		slices.SortFunc(iface.EgressPaths, domain.CompareInventoryEgressPaths)
	}
}

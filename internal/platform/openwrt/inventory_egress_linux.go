//go:build linux

package openwrt

import (
	"encoding/json"
	"net/netip"
	"slices"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
)

func readNetifdInventoryDefaults(status []byte, byName map[string]*NetworkInterface) map[string][]domain.InventoryEgressPath {
	var dump struct {
		Interfaces []struct {
			Name   string                 `json:"interface"`
			Routes []netifdInventoryRoute `json:"route"`
		} `json:"interface"`
	}
	if json.Unmarshal(status, &dump) != nil || len(dump.Interfaces) > 4096 {
		return nil
	}
	result := make(map[string][]domain.InventoryEgressPath, len(dump.Interfaces))
	for _, row := range dump.Interfaces {
		iface := byName[row.Name]
		if iface == nil || !iface.Up || !iface.Available || iface.Pending {
			continue
		}
		paths := observedNetifdDefaults(iface.L3Device, row.Routes)
		slices.SortFunc(paths, domain.CompareInventoryEgressPaths)
		result[row.Name] = paths
	}
	return result
}

type netifdInventoryRoute struct {
	Target  string  `json:"target"`
	Mask    *uint32 `json:"mask"`
	NextHop string  `json:"nexthop"`
	Source  string  `json:"source"`
	Table   *uint32 `json:"table"`
	Metric  *uint32 `json:"metric"`
	Type    *uint32 `json:"type"`
}

func observedNetifdDefaults(device string, routes []netifdInventoryRoute) []domain.InventoryEgressPath {
	if device == "" || len(routes) > 4096 {
		return nil
	}
	var paths []domain.InventoryEgressPath
	for _, route := range routes {
		target, targetErr := netip.ParseAddr(route.Target)
		source, sourceErr := netip.ParsePrefix(route.Source)
		gateway, gatewayErr := netip.ParseAddr(route.NextHop)
		if targetErr != nil || !target.IsUnspecified() || route.Mask == nil || *route.Mask != 0 || sourceErr != nil ||
			source.Bits() != 0 || !source.Addr().IsUnspecified() || source.Addr().BitLen() != target.BitLen() ||
			gatewayErr != nil || gateway.BitLen() != target.BitLen() || route.Type != nil && *route.Type != unix.RTN_UNICAST {
			continue
		}
		path := domain.InventoryEgressPath{Family: "ipv4", NativeDevice: device, RoutingTable: unix.RT_TABLE_MAIN, Metric: route.Metric}
		if target.Is6() {
			path.Family = "ipv6"
		}
		if route.Table != nil {
			path.RoutingTable = *route.Table
		}
		if !gateway.IsUnspecified() {
			path.Gateway = gateway.String()
		}
		if path.Valid() && path.RoutingTable != unix.RT_TABLE_UNSPEC && path.RoutingTable != unix.RT_TABLE_LOCAL {
			paths = append(paths, path)
		}
	}
	return paths
}

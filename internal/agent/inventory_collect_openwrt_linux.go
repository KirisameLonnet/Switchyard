//go:build linux

package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"slices"

	"switchyard/internal/domain"
	"switchyard/internal/inventory"
	"switchyard/internal/platform/openwrt"
)

type OpenWrtInventoryCollector struct{ Linux LinuxInventoryCollector }

func (c OpenWrtInventoryCollector) Collect(ctx context.Context) (NativeInventoryCensus, error) {
	var empty NativeInventoryCensus
	native, err := openwrt.ReadInventory(ctx)
	if err != nil {
		return empty, err
	}
	kernel, err := c.Linux.Collect(ctx)
	if err != nil {
		return empty, err
	}
	after, err := openwrt.ReadInventory(ctx)
	if err != nil {
		return empty, err
	}
	if !reflect.DeepEqual(native, after) {
		return empty, openwrt.ErrChanged
	}
	projected := projectOpenWrtInventory(native, kernel)
	if kernel.Clients != nil {
		if kernel.Clients.automatic {
			projected.Clients = projectPassiveOpenWrtClients(native, kernel.Clients)
			return projected, nil
		}
		names := map[string]string{}
		selected := map[string]bool{}
		for _, name := range kernel.Clients.Interfaces {
			selected[name] = true
		}
		for _, logical := range native.Interfaces {
			if logical.Runtime != nil {
				device := logical.Runtime.L3Device
				if !selected[device] {
					continue
				}
				if old := names[device]; old != "" && old != logical.Name {
					return empty, ErrInventoryReporter
				}
				names[device] = logical.Name
			}
		}
		projected.Clients = &NativeClientCensus{Coverage: kernel.Clients.Coverage, Interfaces: []string{}, Clients: append([]inventory.ClientCandidate{}, kernel.Clients.Clients...)}
		for _, name := range kernel.Clients.Interfaces {
			if names[name] == "" {
				return empty, ErrInventoryReporter
			}
			projected.Clients.Interfaces = append(projected.Clients.Interfaces, names[name])
		}
		for i := range projected.Clients.Clients {
			projected.Clients.Clients[i].Interface = names[projected.Clients.Clients[i].Interface]
		}
	}
	return projected, nil
}

func projectPassiveOpenWrtClients(native openwrt.NativeInventory, kernel *NativeClientCensus) *NativeClientCensus {
	byDevice := map[string][]openwrt.InventoryInterface{}
	for _, logical := range native.Interfaces {
		active := logical.Runtime
		if active != nil && active.L3Device != "" && active.Up && active.Available && !active.Pending {
			byDevice[active.L3Device] = append(byDevice[active.L3Device], logical)
		}
	}
	rows := make([]inventory.ClientCandidate, 0, len(kernel.Clients))
	for _, row := range kernel.Clients {
		logical := byDevice[row.Interface]
		if len(logical) != 1 || logical[0].ConfigurationID == "" || logical[0].Runtime.Dynamic ||
			(row.Client.Kind == "wireguard") != (logical[0].Runtime.Protocol == "wireguard") {
			continue
		}
		row.Interface = logical[0].Name
		rows = append(rows, row)
	}
	return passiveCensus(rows)
}

func projectOpenWrtInventory(native openwrt.NativeInventory, kernel NativeInventoryCensus) NativeInventoryCensus {
	byName := map[string]NativeInventoryInterface{}
	for _, item := range kernel.Interfaces {
		byName[item.Interface.NativeName] = item
	}
	byDevice := map[string][]openwrt.InventoryInterface{}
	for _, logical := range native.Interfaces {
		if active := logical.Runtime; active != nil && active.L3Device != "" && active.Up && active.Available && !active.Pending {
			byDevice[active.L3Device] = append(byDevice[active.L3Device], logical)
		}
	}
	distribution := native.Distribution
	if distribution == "" {
		distribution = "OpenWrt"
	}
	result := NativeInventoryCensus{BootID: kernel.BootID, NativeVersion: distribution + " " + native.Version + "/" + native.Revision + "; " + kernel.NativeVersion, Interfaces: make([]NativeInventoryInterface, 0, len(native.Interfaces))}
	for _, logical := range native.Interfaces {
		item := domain.InventoryInterface{Identity: domain.InventoryInterfaceUncertain, NativeConfigID: logical.ConfigurationID, NativeName: logical.Name,
			NativeDescription: logical.Description, AddressFamilies: []string{}, Link: domain.InventoryLinkUnknown}
		continuity := ""
		if state := logical.Runtime; state != nil {
			device, found := byName[state.L3Device]
			if found {
				item.MTU = device.Interface.MTU
				item.AddressFamilies = append([]string{}, device.Interface.AddressFamilies...)
				if item.NativeDescription == "" {
					item.NativeDescription = device.Interface.NativeDescription
				}
				if state.Up && state.Available && !state.Pending {
					item.Link = device.Interface.Link
					if logical.ConfigurationID != "" && !state.Dynamic {
						if state.Protocol == "wireguard" && len(byDevice[state.L3Device]) == 1 {
							item.WireGuard = device.Interface.WireGuard
						}
						for _, path := range device.Interface.EgressPaths {
							if ownsOpenWrtEgressPath(logical, byDevice[state.L3Device], path) {
								item.EgressPaths = append(item.EgressPaths, path)
							}
						}
					}
				}
				continuity = device.Continuity
			}
			if !state.Up && !state.Pending {
				item.Link = domain.InventoryLinkDown
			}
		}
		// A UCI section name can be deleted/reused and is not a permanent UUID.
		// Only the current kernel boot and observed declaration/object continuity
		// may retain a local assigned ID. Every result remains uncertain.
		if logical.ConfigurationID != "" || continuity != "" {
			// A logical configuration survives its L3 device cycling.
			if logical.ConfigurationID != "" {
				continuity = ""
			}
			digest := sha256.Sum256([]byte(kernel.BootID + "/" + logical.Name + "/" + logical.ConfigurationID + "/" + continuity))
			continuity = hex.EncodeToString(digest[:])
		}
		result.Interfaces = append(result.Interfaces, NativeInventoryInterface{Continuity: continuity, Interface: item})
	}
	return result
}

func ownsOpenWrtEgressPath(logical openwrt.InventoryInterface, peers []openwrt.InventoryInterface, path domain.InventoryEgressPath) bool {
	if len(peers) == 1 {
		return peers[0].Name == logical.Name
	}
	matched := 0
	name := ""
	for _, peer := range peers {
		if slices.ContainsFunc(peer.DefaultRoutes, func(observed domain.InventoryEgressPath) bool {
			return observed.Family == path.Family && observed.NativeDevice == path.NativeDevice && observed.Gateway == path.Gateway &&
				observed.RoutingTable == path.RoutingTable && (observed.Metric == nil || path.Metric != nil && *observed.Metric == *path.Metric || path.Metric == nil && *observed.Metric == 0)
		}) {
			matched++
			name = peer.Name
		}
	}
	return matched == 1 && name == logical.Name
}

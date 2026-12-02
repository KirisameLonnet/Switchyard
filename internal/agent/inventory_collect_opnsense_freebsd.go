//go:build freebsd

package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

type OPNsenseInventoryCollector struct {
	ExpectedJailID   *uint32  `json:"expectedJailId"`
	ClientInterfaces []string `json:"clientInterfaces,omitempty"`
	DiscoverClients  bool     `json:"discoverClients,omitempty"`
}

func (c OPNsenseInventoryCollector) Collect(ctx context.Context) (NativeInventoryCensus, error) {
	var empty NativeInventoryCensus
	if c.ExpectedJailID == nil || *c.ExpectedJailID != 0 {
		return empty, ErrInventoryReporter
	}
	native, err := opnsense.ReadInventory(ctx, *c.ExpectedJailID)
	if err != nil {
		return empty, err
	}
	boot := native.BootID
	result := NativeInventoryCensus{BootID: boot, NativeVersion: "OPNsense " + native.Version + "; FreeBSD " + native.KernelVersion, Interfaces: make([]NativeInventoryInterface, 0, len(native.Interfaces))}
	for _, row := range native.Interfaces {
		link := domain.InventoryLinkUnknown
		switch row.Link {
		case "up":
			link = domain.InventoryLinkUp
		case "down":
			link = domain.InventoryLinkDown
		}
		cookie := sha256.Sum256([]byte(boot + "/" + row.ConfigurationID))
		result.Interfaces = append(result.Interfaces, NativeInventoryInterface{Continuity: hex.EncodeToString(cookie[:]), Interface: domain.InventoryInterface{
			Identity: domain.InventoryInterfaceUncertain, NativeConfigID: row.ConfigurationID, NativeName: row.Device, NativeDescription: row.Description, AddressFamilies: row.AddressFamilies, Link: link, MTU: row.MTU, EgressPaths: row.EgressPaths}})
	}
	wireGuard := projectNativeWireGuard(ctx, result.Interfaces)
	if c.DiscoverClients && len(c.ClientInterfaces) == 0 {
		result.Clients = collectPassiveNativeClients(ctx, result.Interfaces, wireGuard)
	} else {
		result.Clients, err = collectNativeClients(ctx, c.ClientInterfaces)
		if err != nil {
			return empty, err
		}
	}
	return result, nil
}

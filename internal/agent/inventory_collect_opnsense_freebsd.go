//go:build freebsd

package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/netip"
	"slices"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/inventory"
	"switchyard/internal/platform/opnsense"
)

type OPNsenseInventoryCollector struct {
	ExpectedJailID   *uint32                           `json:"expectedJailId"`
	ClientInterfaces []string                          `json:"clientInterfaces,omitempty"`
	DiscoverClients  bool                              `json:"discoverClients,omitempty"`
	ForwardingProbes []opnsense.MeshOriginProbe        `json:"forwardingProbes,omitempty"`
	PreparedPolicy   *domain.OPNsensePolicyPreparation `json:"preparedPolicy,omitempty"`
	// WGPortal is an optional read-only name source; failures only omit the
	// suggested alias.
	WGPortal *inventory.WGPortalSource `json:"wgPortal,omitempty"`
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
	result := NativeInventoryCensus{BootID: boot, NativeVersion: "OPNsense " + native.Version + "; FreeBSD " + native.KernelVersion,
		Interfaces: make([]NativeInventoryInterface, 0, len(native.Interfaces)), pfContinuationVersion: domain.PFRouteContinuationVersion}
	for _, row := range native.Interfaces {
		link := domain.InventoryLinkUnknown
		switch row.Link {
		case "up":
			link = domain.InventoryLinkUp
		case "down":
			link = domain.InventoryLinkDown
		}
		cookie := sha256.Sum256([]byte(boot + "/" + row.ConfigurationID))
		var index uint32
		if current, err := net.InterfaceByName(row.Device); err == nil && current.Index > 0 &&
			current.MTU > 0 && uint64(current.MTU) == uint64(row.MTU) {
			index = uint32(current.Index)
		}
		result.Interfaces = append(result.Interfaces, NativeInventoryInterface{Continuity: hex.EncodeToString(cookie[:]), Interface: domain.InventoryInterface{
			Identity: domain.InventoryInterfaceUncertain, NativeConfigID: row.ConfigurationID, NativeName: row.Device, NativeDescription: row.Description, AddressFamilies: row.AddressFamilies, Link: link, MTU: row.MTU, EgressPaths: row.EgressPaths}, kernelIndex: index})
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
	if c.WGPortal != nil {
		_ = applyWGPortalNames(ctx, c.WGPortal, result.Clients)
	}
	result.Forwarding = c.observeMeshOrigins(ctx, result.Interfaces)
	return result, nil
}

func (c OPNsenseInventoryCollector) observeMeshOrigins(ctx context.Context, interfaces []NativeInventoryInterface) []nativeForwardingSample {
	probes := c.ForwardingProbes
	if len(probes) == 0 && c.DiscoverClients {
		probes = opnsense.DiscoverMeshOriginProbes()
	}
	if len(probes) > domain.MaxInventoryForwardingSamples/2 {
		probes = nil
	}
	if c.PreparedPolicy == nil && len(probes) == 0 {
		return nil
	}
	ctx, stop := context.WithTimeout(ctx, 12*time.Second)
	defer stop()
	index := map[string]NativeInventoryInterface{}
	for _, row := range interfaces {
		if index[row.Interface.NativeName].Interface.NativeName != "" {
			row.kernelIndex = 0
		}
		index[row.Interface.NativeName] = row
	}
	var out []nativeForwardingSample
	for _, probe := range probes {
		if ctx.Err() != nil {
			break
		}
		path, err := opnsense.ObserveMeshOrigin(ctx, probe)
		if err != nil {
			continue
		}
		r := path.Rule.Rule
		in, exit := index[r.Device], index[r.TargetGateway.Device]
		if in.kernelIndex == 0 || exit.kernelIndex == 0 || in.kernelIndex == exit.kernelIndex || exit.Interface.WireGuard == nil {
			continue
		}
		digest := path.Digest()
		forward := domain.InventoryForwardingSample{Source: r.Source, Destination: r.Destination,
			Prefix: netip.PrefixFrom(r.Destination, r.Destination.BitLen()), Gateway: r.TargetGateway.NextHop,
			Model: domain.InventoryForwardingOPNsenseOriginModel, NativeSHA256: digest, OPNsense: path}
		reply := domain.InventoryForwardingSample{Source: r.Destination, Destination: r.Source, Prefix: path.Return.Prefix,
			Gateway: path.Return.Gateway, Model: forward.Model, NativeSHA256: digest, OPNsense: path}
		out = append(out, nativeForwardingSample{source: in.kernelIndex, outgoing: exit.kernelIndex, sample: forward},
			nativeForwardingSample{source: exit.kernelIndex, outgoing: in.kernelIndex, sample: reply})
	}
	if c.PreparedPolicy == nil || len(out) >= domain.MaxInventoryForwardingSamples || ctx.Err() != nil {
		return out
	}
	for _, p := range opnsense.ObservePreparedMeshOrigins(ctx, *c.PreparedPolicy) {
		if len(out) >= domain.MaxInventoryForwardingSamples {
			break
		}
		in, exit := index[p.Return.Device], index[p.NextHop.Device]
		if in.kernelIndex == 0 || exit.kernelIndex == 0 || in.kernelIndex == exit.kernelIndex || exit.Interface.WireGuard == nil {
			continue
		}
		forward := domain.InventoryForwardingSample{Source: p.Return.Destination, Destination: p.Destination,
			Prefix: netip.PrefixFrom(p.Destination, p.Destination.BitLen()), Gateway: p.NextHop.Destination,
			Model: domain.InventoryForwardingOPNsensePreparedModel, NativeSHA256: p.Digest(), PreparedOPNsense: p}
		reply := domain.InventoryForwardingSample{Source: p.Destination, Destination: p.Return.Destination,
			Prefix: p.Return.Prefix, Gateway: p.Return.Gateway, Model: forward.Model,
			NativeSHA256: forward.NativeSHA256, PreparedOPNsense: p}
		if slices.ContainsFunc(out, func(row nativeForwardingSample) bool {
			return row.source == in.kernelIndex && domain.CompareInventoryForwarding(row.sample, forward) == 0 ||
				row.source == exit.kernelIndex && domain.CompareInventoryForwarding(row.sample, reply) == 0
		}) {
			continue
		}
		out = append(out, nativeForwardingSample{source: in.kernelIndex, outgoing: exit.kernelIndex, sample: forward},
			nativeForwardingSample{source: exit.kernelIndex, outgoing: in.kernelIndex, sample: reply})
	}
	return out
}

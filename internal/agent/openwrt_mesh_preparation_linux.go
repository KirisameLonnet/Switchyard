//go:build linux

package agent

import (
	"context"
	"net"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/inventory"
	"switchyard/internal/platform/openwrt"
)

// PrepareOpenWrtMeshTerminal proves the requested terminal against the
// live WireGuard peer, kernel return route and reserved fw4 path.
func PrepareOpenWrtMeshTerminal(ctx context.Context, job domain.PolicyPreparationJob, intent domain.ResolvedPolicy,
	management openwrt.ManagementPath,
) (compiler.OpenWrtPolicyCapabilities, error) {
	var empty compiler.OpenWrtPolicyCapabilities
	p := job.OpenWrtMesh
	if p == nil || !p.Valid() {
		return empty, domain.ErrPolicyPreparation
	}
	native, err := openwrt.ReadInventory(ctx)
	if err != nil {
		return empty, err
	}
	find := func(name string) (openwrt.NetworkInterface, bool) {
		var found openwrt.NetworkInterface
		for _, row := range native.Interfaces {
			if row.Name != name || row.ConfigurationID == "" || row.Runtime == nil || !row.Runtime.Up ||
				row.Runtime.Pending || row.Runtime.Dynamic || !row.Runtime.Available || row.Runtime.L3Device == "" {
				continue
			}
			if found.L3Device != "" {
				return openwrt.NetworkInterface{}, false
			}
			found = *row.Runtime
		}
		return found, found.L3Device != ""
	}
	ingress, inOK := find(p.IngressNetwork)
	egress, outOK := find(p.EgressNetwork)
	if !inOK || !outOK || ingress.Protocol != "wireguard" || ingress.L3Device == egress.L3Device {
		return empty, openwrt.ErrRoutedLease
	}
	dev, err := net.InterfaceByName(ingress.L3Device)
	if err != nil || dev.Index <= 0 || dev.MTU <= 0 || dev.Flags&net.FlagUp == 0 {
		return empty, openwrt.ErrRoutedLease
	}
	exit, err := net.InterfaceByName(egress.L3Device)
	if err != nil || exit.Index <= 0 || exit.Flags&net.FlagUp == 0 {
		return empty, openwrt.ErrRoutedLease
	}
	peerOK := func() bool {
		item := []NativeInventoryInterface{{Interface: domain.InventoryInterface{NativeName: dev.Name, MTU: uint32(dev.MTU)}}}
		projectNativeWireGuard(ctx, item)
		wire := item[0].Interface.WireGuard
		if wire == nil {
			return false
		}
		best, selected, recent := -1, "", false
		for _, peer := range wire.Peers {
			for _, prefix := range peer.AllowedIPs {
				if !prefix.Contains(p.Source) || prefix.Bits() < best {
					continue
				}
				if prefix.Bits() == best && selected != peer.PublicKeyDigest {
					return false
				}
				best, selected = prefix.Bits(), peer.PublicKeyDigest
				recent = time.Since(time.Unix(peer.LastHandshakeUnix, 0)) <= domain.InventoryWireGuardHandshakeLifetime
			}
		}
		return selected == p.PeerDigest && recent
	}
	if !peerOK() {
		return empty, openwrt.ErrRoutedReply
	}
	reply, err := inventory.QueryLocalFIB(ctx, inventory.LocalFIBQuery{Source: p.Destination, Destination: p.Source,
		IngressIfIndex: uint32(exit.Index), ExpectedIfIndex: uint32(dev.Index), ExpectedTable: 254})
	if err != nil || reply.Status != inventory.LocalFIBMatch || reply.Route.Gateway.IsValid() {
		return empty, openwrt.ErrRoutedReply
	}
	model, lease, err := compiler.ProjectOpenWrtMeshTerminal(job, dev.Name, reply.Route.Destination)
	if err != nil {
		return empty, err
	}
	if lease.Path.Native.Egress != exit.Name {
		return empty, openwrt.ErrRoutedLease
	}
	result, err := PrepareOpenWrtPolicyCandidate(ctx, intent, model, []domain.OpenWrtPolicyRouteLease{lease}, nil)
	if err != nil {
		return empty, err
	}
	if !peerOK() {
		return empty, openwrt.ErrRoutedReply
	}
	if err := VerifyOpenWrtPolicyExecution(ctx, management, result.Preparation); err != nil {
		return empty, err
	}
	result.EnrolledExecutionVerified = true
	return result, nil
}

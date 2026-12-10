//go:build linux

package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"switchyard/internal/domain"
	"switchyard/internal/inventory"
	"switchyard/internal/platform/linuxnft"
)

type LinuxInventoryCollector struct {
	NamespaceDevice  uint64                        `json:"namespaceDevice"`
	NamespaceInode   uint64                        `json:"namespaceInode"`
	ClientInterfaces []string                      `json:"clientInterfaces,omitempty"`
	DiscoverClients  bool                          `json:"discoverClients,omitempty"`
	ForwardingProbes []LinuxForwardingProbe        `json:"forwardingProbes,omitempty"`
	MeshForwarding   *LinuxMeshForwarding          `json:"meshForwarding,omitempty"`
	MeshDeployment   *LinuxInventoryMeshDeployment `json:"meshDeployment,omitempty"`
	// WGPortal is an optional read-only name source. Failures only omit the
	// suggested alias; discovery and identity are unaffected.
	WGPortal *inventory.WGPortalSource `json:"wgPortal,omitempty"`
}

type LinuxInventoryMeshDeployment struct {
	NFTPath    string                   `json:"nftPath"`
	NFTVersion string                   `json:"nftVersion"`
	Leases     linuxnft.RoutedLease     `json:"leases"`
	Uplinks    []domain.LinuxMeshUplink `json:"uplinks"`
}

// Collect uses the current kernel netlink interface census and sysfs native
// alias/state. A boot/netns/kobject cookie proves local continuity for rename;
// it is never advertised as a stable native configuration ID. Without such a
// configuration identity, interfaces remain explicitly uncertain/unmanaged.
func (c LinuxInventoryCollector) Collect(ctx context.Context) (NativeInventoryCensus, error) {
	var result NativeInventoryCensus
	var sampleErr error
	routeErr := inventory.ObserveStableLocalRouting(ctx, func() error {
		result, sampleErr = c.collectInterfaces(ctx)
		if sampleErr != nil {
			return sampleErr
		}
		routes, err := inventory.ObserveLocalRoutes(ctx)
		if err == nil {
			projectLinuxInventoryEgress(result.Interfaces, routes.Routes)
		}
		result.Forwarding = collectLinuxForwardingWithOwner(ctx, c.ForwardingProbes, c.MeshForwarding)
		if len(result.Forwarding) != 0 && c.MeshForwarding != nil && c.MeshDeployment != nil {
			result.LinuxMesh = c.MeshDeployment.observe(ctx, c.MeshForwarding.Pool)
		}
		return err
	})
	if sampleErr != nil {
		return NativeInventoryCensus{}, sampleErr
	}
	if result.BootID == "" {
		var err error
		result, err = c.collectInterfaces(ctx)
		if err != nil {
			return NativeInventoryCensus{}, err
		}
	}
	if routeErr != nil {
		result.Forwarding = nil
		result.LinuxMesh = nil
		for i := range result.Interfaces {
			result.Interfaces[i].Interface.EgressPaths = nil
		}
	}
	wireGuard := projectNativeWireGuard(ctx, result.Interfaces)
	if c.DiscoverClients && len(c.ClientInterfaces) == 0 {
		result.Clients = collectPassiveNativeClients(ctx, result.Interfaces, wireGuard)
	} else {
		clients, err := collectNativeClients(ctx, c.ClientInterfaces)
		if err != nil {
			return NativeInventoryCensus{}, err
		}
		result.Clients = clients
	}
	if c.WGPortal != nil {
		// A name suggestion is optional evidence: an unreachable, slow or
		// malformed source must never fail discovery.
		_ = applyWGPortalNames(ctx, c.WGPortal, result.Clients)
	}
	return result, nil
}

func (d LinuxInventoryMeshDeployment) observe(ctx context.Context, pool domain.LinuxMeshPool) *domain.InventoryLinuxMeshCapacity {
	chain := func(lease linuxnft.BlockLease) domain.LinuxRouteChain {
		return domain.LinuxRouteChain{Table: lease.Table, Chain: lease.Chain, LeaseID: lease.LeaseID}
	}
	pre := d.Leases.Prerouting
	identity := domain.LinuxRoutedProgram{NodeID: pre.NodeID, NamespaceID: pre.Namespace, NFTVersion: d.NFTVersion,
		Prerouting: chain(pre), Forwarding: chain(d.Leases.Forwarding)}
	observed, err := linuxnft.ObserveNeutralRouted(ctx, d.NFTPath, pre.TenantID, d.Leases, identity)
	if err != nil {
		return nil
	}
	identity.Prerouting.BaseDigest, identity.Forwarding.BaseDigest = observed.Prerouting, observed.Forwarding
	capacity := domain.InventoryLinuxMeshCapacity{Pool: pool, Uplinks: d.Uplinks, NFTVersion: d.NFTVersion,
		Prerouting: identity.Prerouting, Forwarding: identity.Forwarding}
	if !capacity.Valid() {
		return nil
	}
	return &capacity
}

func (c LinuxInventoryCollector) collectInterfaces(ctx context.Context) (NativeInventoryCensus, error) {
	var empty NativeInventoryCensus
	if ctx == nil || c.NamespaceDevice == 0 || c.NamespaceInode == 0 {
		return empty, ErrInventoryReporter
	}
	namespace, err := os.Stat("/proc/self/ns/net")
	if err != nil {
		return empty, err
	}
	identity, ok := namespace.Sys().(*syscall.Stat_t)
	if !ok || uint64(identity.Dev) != c.NamespaceDevice || identity.Ino != c.NamespaceInode {
		return empty, ErrInventoryReporter
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return empty, err
	}
	bootID := strings.TrimSpace(string(boot))
	if !domain.ValidInventoryBootID(bootID) {
		return empty, ErrInventoryReporter
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return empty, err
	}
	release, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return empty, err
	}
	result := NativeInventoryCensus{BootID: bootID, NativeVersion: "Linux " + strings.TrimSpace(string(release)), Interfaces: make([]NativeInventoryInterface, 0, len(interfaces))}
	for _, native := range interfaces {
		if err := ctx.Err(); err != nil {
			return empty, err
		}
		if native.Name == "" || filepath.Base(native.Name) != native.Name || native.MTU < 0 || native.Index <= 0 || uint64(native.Index) > uint64(^uint32(0)) {
			return empty, ErrInventoryReporter
		}
		path := filepath.Join("/sys/class/net", native.Name)
		index, err := os.ReadFile(filepath.Join(path, "ifindex"))
		if err != nil || strings.TrimSpace(string(index)) != strconv.Itoa(native.Index) {
			return empty, ErrInventoryReporter
		}
		object, err := os.Stat(path)
		if err != nil {
			return empty, err
		}
		stat, ok := object.Sys().(*syscall.Stat_t)
		if !ok {
			return empty, ErrInventoryReporter
		}
		alias, err := os.ReadFile(filepath.Join(path, "ifalias"))
		if err != nil {
			return empty, err
		}
		state, err := os.ReadFile(filepath.Join(path, "operstate"))
		if err != nil {
			return empty, err
		}
		link := domain.InventoryLinkUnknown
		switch strings.TrimSpace(string(state)) {
		case "up":
			link = domain.InventoryLinkUp
		case "down", "notpresent", "lowerlayerdown":
			link = domain.InventoryLinkDown
		case "unknown":
			// Linux TUN reports UNKNOWN operstate even when its forwarding
			// queue is attached. The driver's carrier still distinguishes an
			// active point-to-point device from an unconnected persistent TUN.
			if native.Flags&(net.FlagUp|net.FlagPointToPoint) == net.FlagUp|net.FlagPointToPoint {
				if _, err := os.Stat(filepath.Join(path, "tun_flags")); err == nil {
					carrier, err := os.ReadFile(filepath.Join(path, "carrier"))
					if err == nil && strings.TrimSpace(string(carrier)) == "1" {
						link = domain.InventoryLinkUp
					} else if err == nil && strings.TrimSpace(string(carrier)) == "0" {
						link = domain.InventoryLinkDown
					}
				}
			}
		case "dormant", "testing":
		default:
			return empty, ErrInventoryReporter
		}
		addresses, err := native.Addrs()
		if err != nil {
			return empty, err
		}
		families := map[string]bool{}
		for _, address := range addresses {
			ip, _, err := net.ParseCIDR(address.String())
			if err != nil {
				return empty, err
			}
			if ip.To4() != nil {
				families["ipv4"] = true
			} else if ip.To16() != nil {
				families["ipv6"] = true
			} else {
				return empty, ErrInventoryReporter
			}
		}
		list := make([]string, 0, len(families))
		for family := range families {
			list = append(list, family)
		}
		sort.Strings(list)
		cookie := sha256.Sum256([]byte(fmt.Sprintf("%s/%d/%d/%d/%d", bootID, c.NamespaceDevice, c.NamespaceInode, uint64(stat.Dev), stat.Ino)))
		result.Interfaces = append(result.Interfaces, NativeInventoryInterface{Continuity: hex.EncodeToString(cookie[:]), kernelIndex: uint32(native.Index), Interface: domain.InventoryInterface{
			Identity: domain.InventoryInterfaceUncertain, NativeName: native.Name, NativeDescription: strings.TrimSuffix(string(alias), "\n"), AddressFamilies: list, Link: link, MTU: uint32(native.MTU)}})
	}
	return result, nil
}

//go:build linux || freebsd

package agent

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"sort"
	"syscall"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/inventory"
)

const maxPassiveClientRows = 256

type passiveClientInterfaces struct {
	prefixes  map[string][]netip.Prefix
	own       map[string]bool
	lan       map[string]bool
	wireGuard []string
}

func collectPassiveNativeClients(ctx context.Context, natives []NativeInventoryInterface, wg nativeWireGuardClientSample) *NativeClientCensus {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	interfaces := readPassiveClientInterfaces(natives)
	now := time.Now()
	var leases []inventory.ClientEvidence
	for _, file := range nativeClientLeaseFiles() {
		raw, err := passiveLeaseBytes(file)
		if err != nil {
			continue
		}
		rows, err := inventory.ParseDnsmasqClientLeases(raw, interfaces.prefixes, now)
		if err == nil {
			leases = append(leases, rows...)
		}
	}
	var neighbors []inventory.ClientEvidence
	if len(leases) != 0 {
		// Neighbors may corroborate or contradict a real local lease. Bare
		// ARP observations do not introduce automatic clients.
		neighbors, _ = nativeClientNeighbors(ctx)
	}
	return passiveCensus(append(passiveLANClients(interfaces, leases, neighbors, now),
		passiveWireGuardClients(interfaces, wg, now)...))
}

func readPassiveClientInterfaces(rows []NativeInventoryInterface) passiveClientInterfaces {
	out := passiveClientInterfaces{prefixes: map[string][]netip.Prefix{}, own: map[string]bool{}, lan: map[string]bool{}}
	names := map[string]int{}
	for _, row := range rows {
		names[row.Interface.NativeName]++
	}
	for _, row := range rows {
		name := row.Interface.NativeName
		if names[name] != 1 || row.Continuity == "" || row.Interface.Link == domain.InventoryLinkDown {
			continue
		}
		live, err := net.InterfaceByName(name)
		if err != nil || live.Index <= 0 || row.kernelIndex != 0 && uint64(live.Index) != uint64(row.kernelIndex) ||
			live.Flags&net.FlagUp == 0 || live.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := live.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err == nil && !prefix.Addr().IsUnspecified() {
				out.prefixes[name] = append(out.prefixes[name], prefix)
				out.own[name+"/"+prefix.Addr().String()] = true
			}
		}
		if row.Interface.WireGuard != nil {
			out.wireGuard = append(out.wireGuard, name)
		} else if len(live.HardwareAddr) == 6 && live.HardwareAddr[0]&1 == 0 && live.Flags&net.FlagBroadcast != 0 {
			out.lan[name] = true
		}
	}
	return out
}

func passiveLANClients(interfaces passiveClientInterfaces, leases, neighbors []inventory.ClientEvidence, now time.Time) []inventory.ClientCandidate {
	var eligible []inventory.ClientEvidence
	targets := map[string]bool{}
	selected := map[string]bool{}
	for _, lease := range leases {
		key := lease.Interface + "/" + lease.Address
		if !interfaces.lan[lease.Interface] || interfaces.own[key] {
			continue
		}
		eligible = append(eligible, lease)
		targets[key] = true
		selected[lease.Interface] = true
	}
	var corroboration []inventory.ClientEvidence
	for _, row := range neighbors {
		if targets[row.Interface+"/"+row.Address] {
			corroboration = append(corroboration, row)
		}
	}
	names := make([]string, 0, len(selected))
	for name := range selected {
		names = append(names, name)
	}
	rows, err := inventory.MergeClientEvidence(names, corroboration, eligible, nil, nil, now)
	if err != nil {
		return nil
	}
	return slices.DeleteFunc(rows, func(row inventory.ClientCandidate) bool {
		return !slices.Contains(row.Client.Sources, "dhcp-v4")
	})
}

func passiveWireGuardClients(interfaces passiveClientInterfaces, wg nativeWireGuardClientSample, now time.Time) []inventory.ClientCandidate {
	rows, err := inventory.MergeClientEvidence(interfaces.wireGuard, nil, nil, wg.allowed, wg.handshakes, now)
	if err != nil {
		return nil
	}
	owners := map[string]int{}
	for _, row := range rows {
		for _, address := range row.Client.Addresses {
			owners[row.Interface+"/"+address]++
		}
	}
	return slices.DeleteFunc(rows, func(row inventory.ClientCandidate) bool {
		if row.Client.Visibility != domain.SubjectIndividual {
			return true
		}
		for _, address := range row.Client.Addresses {
			prefix, err := netip.ParsePrefix(address)
			if err != nil || !prefix.Addr().IsGlobalUnicast() || interfaces.own[row.Interface+"/"+prefix.Addr().String()] ||
				owners[row.Interface+"/"+address] != 1 {
				return true
			}
		}
		return false
	})
}

func passiveCensus(rows []inventory.ClientCandidate) *NativeClientCensus {
	if len(rows) == 0 || len(rows) > maxPassiveClientRows {
		return nil
	}
	interfaces, coverage := map[string]bool{}, map[string]bool{}
	result := &NativeClientCensus{Clients: rows, automatic: true}
	for _, row := range rows {
		interfaces[row.Interface] = true
		for _, source := range row.Client.Sources {
			if source != "wireguard-handshake" {
				coverage[source] = true
			}
		}
	}
	if len(interfaces) > 128 {
		return nil
	}
	for name := range interfaces {
		result.Interfaces = append(result.Interfaces, name)
	}
	for source := range coverage {
		result.Coverage = append(result.Coverage, source)
	}
	sort.Strings(result.Interfaces)
	sort.Strings(result.Coverage)
	return result
}

func passiveLeaseBytes(path string) ([]byte, error) {
	handle, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer handle.Close()
	before, err := handle.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm()&0022 != 0 {
		return nil, inventory.ErrClientEvidence
	}
	state, ok := before.Sys().(*syscall.Stat_t)
	if !ok || state.Uid != 0 || before.Size() > 4<<20 {
		return nil, inventory.ErrClientEvidence
	}
	raw, err := io.ReadAll(io.LimitReader(handle, (4<<20)+1))
	after, statErr := handle.Stat()
	if err != nil || statErr != nil || int64(len(raw)) != before.Size() || after.Size() != before.Size() || after.ModTime() != before.ModTime() {
		return nil, inventory.ErrClientEvidence
	}
	return raw, nil
}

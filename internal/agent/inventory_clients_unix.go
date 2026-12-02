//go:build linux || freebsd

package agent

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"switchyard/internal/domain"
	"switchyard/internal/inventory"
	"time"
)

type NativeClientCensus struct {
	Interfaces []string                    `json:"interfaces"`
	Coverage   []string                    `json:"coverage"`
	Clients    []inventory.ClientCandidate `json:"clients"`
	automatic  bool
}

func collectNativeClients(ctx context.Context, selected []string) (*NativeClientCensus, error) {
	if len(selected) == 0 {
		return nil, nil
	}
	if len(selected) > 128 {
		return nil, inventory.ErrClientEvidence
	}
	interfaces := map[string][]netip.Prefix{}
	own := map[string]bool{}
	for _, name := range selected {
		if _, exists := interfaces[name]; exists {
			return nil, inventory.ErrClientEvidence
		}
		native, err := net.InterfaceByName(name)
		if err != nil {
			return nil, err
		}
		addresses, err := native.Addrs()
		if err != nil {
			return nil, err
		}
		interfaces[name] = []netip.Prefix{}
		for _, address := range addresses {
			p, e := netip.ParsePrefix(address.String())
			if e != nil {
				return nil, e
			}
			interfaces[name] = append(interfaces[name], p)
			own[name+"/"+p.Addr().String()] = true
		}
	}
	allowed, err := exec.CommandContext(ctx, "wg", "show", "all", "allowed-ips").Output()
	if err != nil {
		return nil, err
	}
	handshakes, err := exec.CommandContext(ctx, "wg", "show", "all", "latest-handshakes").Output()
	if err != nil {
		return nil, err
	}
	neighbors, err := nativeClientNeighbors(ctx)
	if err != nil {
		return nil, err
	}
	coverage := []string{"neighbor-v4", "wireguard-allowed-ips"}
	if ipv6, available := nativeIPv6ClientNeighbors(ctx); available {
		neighbors = append(neighbors, ipv6...)
		coverage = append(coverage, "neighbor-v6")
	}
	filtered := neighbors[:0]
	for _, row := range neighbors {
		if !own[row.Interface+"/"+row.Address] {
			filtered = append(filtered, row)
		}
	}
	neighbors = filtered
	now := time.Now()
	leases := []inventory.ClientEvidence{}
	coveredDHCP := false
	for _, file := range nativeClientLeaseFiles() {
		raw, e := readClientEvidenceFile(file)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return nil, e
		}
		rows, e := inventory.ParseDnsmasqClientLeases(raw, interfaces, now)
		if e != nil {
			return nil, e
		}
		leases = append(leases, rows...)
		coveredDHCP = true
	}
	if coveredDHCP {
		coverage = append(coverage, "dhcp-v4")
	}
	clients, err := inventory.MergeClientEvidence(selected, neighbors, leases, allowed, handshakes, now)
	if err != nil {
		return nil, err
	}
	after, err := exec.CommandContext(ctx, "wg", "show", "all", "allowed-ips").Output()
	if err != nil || !bytes.Equal(allowed, after) {
		return nil, inventory.ErrClientEvidence
	}
	return &NativeClientCensus{Interfaces: append([]string{}, selected...), Coverage: coverage, Clients: clients}, nil
}

func readClientEvidenceFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, (4<<20)+1))
	if err != nil || len(raw) > 4<<20 {
		return nil, inventory.ErrClientEvidence
	}
	return raw, nil
}

func projectNativeClients(census *NativeClientCensus, interfaces []domain.InventoryInterface, scope domain.InventoryObservationScope, source domain.InventorySource) (*domain.InventoryClientCensus, error) {
	if census == nil {
		return nil, nil
	}
	ids := map[string]string{}
	for _, row := range interfaces {
		ids[row.NativeName] = row.InterfaceID
	}
	result := &domain.InventoryClientCensus{SchemaVersion: domain.NativeClientCensusVersion, Complete: true, Interfaces: []string{}, Coverage: append([]string{}, census.Coverage...), Clients: []domain.InventoryClient{}}
	for _, name := range census.Interfaces {
		id := ids[name]
		if id == "" {
			return nil, inventory.ErrClientEvidence
		}
		result.Interfaces = append(result.Interfaces, id)
	}
	for _, native := range census.Clients {
		row := native.Client
		row.InterfaceID = ids[native.Interface]
		if row.InterfaceID == "" {
			return nil, inventory.ErrClientEvidence
		}
		row.CandidateID = domain.InventoryClientFingerprint(scope, source, row)
		result.Clients = append(result.Clients, row)
	}
	sort.Strings(result.Interfaces)
	sort.Strings(result.Coverage)
	sort.Slice(result.Clients, func(i, j int) bool { return result.Clients[i].CandidateID < result.Clients[j].CandidateID })
	return result, nil
}

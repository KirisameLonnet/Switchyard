//go:build linux

package agent

import (
	"context"
	"switchyard/internal/inventory"
)

func nativeClientNeighbors(ctx context.Context) ([]inventory.ClientEvidence, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	raw, err := readClientEvidenceFile("/proc/net/arp")
	if err != nil {
		return nil, err
	}
	return inventory.ParseLinuxClientARP(raw)
}

func nativeIPv6ClientNeighbors(ctx context.Context) ([]inventory.ClientEvidence, bool) {
	raw, err := runForwardProbe(ctx, "ip", "-6", "-j", "neigh", "show")
	if err != nil {
		return nil, false
	}
	rows, err := inventory.ParseLinuxClientNDP(raw, "")
	return rows, err == nil
}

func nativeClientLeaseFiles() []string {
	return []string{"/tmp/dhcp.leases", "/var/lib/misc/dnsmasq.leases"}
}

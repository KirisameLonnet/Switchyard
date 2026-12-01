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
func nativeClientLeaseFiles() []string {
	return []string{"/tmp/dhcp.leases", "/var/lib/misc/dnsmasq.leases"}
}

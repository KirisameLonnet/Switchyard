//go:build freebsd

package agent

import (
	"context"
	"os/exec"
	"regexp"
	"strings"
	"switchyard/internal/inventory"
)

func nativeClientNeighbors(ctx context.Context) ([]inventory.ClientEvidence, error) {
	raw, err := exec.CommandContext(ctx, "/usr/sbin/arp", "-an").Output()
	if err != nil {
		return nil, err
	}
	pattern := regexp.MustCompile(`^\S+ \(([^)]+)\) at ([^ ]+) on ([^ ]+)`)
	rows := []inventory.ClientEvidence{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		m := pattern.FindStringSubmatch(line)
		if m == nil {
			return nil, inventory.ErrClientEvidence
		}
		if m[2] == "(incomplete)" {
			continue
		}
		rows = append(rows, inventory.ClientEvidence{Interface: m[3], Address: m[1], MAC: m[2], Source: "neighbor-v4"})
	}
	return rows, nil
}
func nativeIPv6ClientNeighbors(context.Context) ([]inventory.ClientEvidence, bool) {
	return nil, false
}

func nativeClientLeaseFiles() []string {
	return []string{"/var/db/dnsmasq.leases", "/var/dhcpd/var/db/dnsmasq.leases"}
}

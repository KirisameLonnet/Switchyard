package opnsense

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// unboundForwardingFailure reads the native list_forwards format. The managed
// suffix must forward to this listener, including more specific forward zones.
func unboundForwardingFailure(output string, suffixes []string, addresses []netip.Addr, port uint16) domain.ResolverForwardingFailure {
	forwards := make(map[string]bool)
	for line := range strings.SplitSeq(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[1] != "IN" || fields[2] != "forward" {
			continue
		}
		suffix, err := compiler.NormalizeDNSName(fields[0])
		if err != nil {
			continue
		}
		targets := fields[3:]
		if len(targets) > 0 && targets[0] == "+i" {
			targets = targets[1:]
		}
		matches := len(targets) != 0
		for _, target := range targets {
			address, configuredPort := target, uint64(53)
			if host, rawPort, explicit := strings.Cut(target, "@"); explicit {
				address = host
				configuredPort, _ = strconv.ParseUint(rawPort, 10, 16)
			}
			ip, err := netip.ParseAddr(address)
			matches = matches && err == nil && configuredPort == uint64(port) && slices.Contains(addresses, ip.Unmap())
		}
		if prior, exists := forwards[suffix]; exists {
			matches = matches && prior
		}
		forwards[suffix] = matches
	}
	var missing domain.ResolverForwardingFailure
	for _, suffix := range suffixes {
		if !forwards[suffix] || hasUnboundForwardingOverride(suffix, forwards) {
			missing = append(missing, suffix)
		}
	}
	return missing
}

func hasUnboundForwardingOverride(suffix string, forwards map[string]bool) bool {
	for zone, matches := range forwards {
		if !matches && strings.HasSuffix(zone, "."+suffix) {
			return true
		}
	}
	return false
}

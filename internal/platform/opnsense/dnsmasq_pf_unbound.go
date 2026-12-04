package opnsense

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// unboundForwardingFailure checks the operator's generated forwarding config
// against the live zones. In Unbound 1.24.2 list_forwards omits target ports.
func unboundForwardingFailure(output string, config []byte, suffixes []string, addresses []netip.Addr, port uint16) domain.ResolverForwardingFailure {
	configured := unboundForwardingDeclarations(config)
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
		expected := slices.Clone(configured[suffix])
		matches := len(targets) != 0 && len(targets) == len(expected)
		for _, target := range targets {
			ip, shownPort, explicit := unboundForwardingEndpoint(target)
			index := slices.IndexFunc(expected, func(configured string) bool {
				addr, configuredPort, _ := unboundForwardingEndpoint(configured)
				return addr == ip && configuredPort == port
			})
			if !ip.IsValid() || !slices.Contains(addresses, ip) || explicit && shownPort != port || index < 0 {
				matches = false
				break
			}
			expected = slices.Delete(expected, index, index+1)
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

func unboundForwardingEndpoint(target string) (netip.Addr, uint16, bool) {
	address, rawPort, explicit := strings.Cut(target, "@")
	port := uint64(53)
	if explicit {
		port, _ = strconv.ParseUint(rawPort, 10, 16)
	}
	ip, _ := netip.ParseAddr(address)
	return ip.Unmap(), uint16(port), explicit
}

// The OPNsense Query Forwarding template emits one forward-zone per suffix.
// TLS and hostname destinations cannot attest the plain Dnsmasq listener.
func unboundForwardingDeclarations(config []byte) map[string][]string {
	result := make(map[string][]string)
	var suffix string
	var inZone bool
	for line := range strings.SplitSeq(string(config), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok || strings.HasPrefix(key, "#") {
			continue
		}
		if strings.TrimSpace(value) == "" {
			inZone, suffix = key == "forward-zone", ""
			continue
		}
		if !inZone {
			continue
		}
		value = strings.TrimSpace(value)
		switch key {
		case "name":
			suffix, _ = compiler.NormalizeDNSName(strings.Trim(value, "\""))
		case "forward-addr":
			result[suffix] = append(result[suffix], value)
		case "forward-host":
			result[suffix] = append(result[suffix], "")
		case "forward-tls-upstream":
			if value == "yes" {
				result[suffix] = append(result[suffix], "")
			}
		}
	}
	return result
}

func hasUnboundForwardingOverride(suffix string, forwards map[string]bool) bool {
	for zone, matches := range forwards {
		if !matches && strings.HasSuffix(zone, "."+suffix) {
			return true
		}
	}
	return false
}

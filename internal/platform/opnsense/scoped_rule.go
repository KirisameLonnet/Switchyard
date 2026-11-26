package opnsense

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"switchyard/internal/domain"
)

func validGateway(name string) bool {
	return len(name) > 0 && len(name) <= 32 && strings.IndexFunc(name, func(r rune) bool {
		return !(r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r == '_' || r == '-')
	}) < 0
}

// Interpret the fixed platform's numeric PF rendering for one exact pass.
// Additional matching fields, state options and gateway pools require a
// different native profile.
var exactRouteTo = regexp.MustCompile(
	`^pass in(?: log)? quick on ([a-zA-Z0-9_-]+) route-to \(([a-zA-Z0-9_-]+) (\S+)\)` +
		` (inet6?) proto (tcp|udp) from (\S+) to (\S+) port = ([0-9]{1,5})` +
		`( flags S/SA)? keep state label "([a-f0-9-]{36})"(?: ridentifier [0-9]+)?$`,
)

func selectActiveRule(rules string, rule domain.OPNsenseFilterRule) (uint32, string) {
	label := `label "` + rule.UUID + `"`
	var position, selected uint32
	var digest string
	for line := range strings.SplitSeq(rules, "\n") {
		position++
		if !strings.Contains(line, label) {
			continue
		}
		if selected != 0 || !matchActiveRule(line, rule) {
			return 0, ""
		}
		selected, digest = position, hashObservation(line)
	}
	return selected, digest
}

func matchActiveRule(line string, rule domain.OPNsenseFilterRule) bool {
	match := exactRouteTo.FindStringSubmatch(line)
	if match == nil {
		return false
	}
	ingress, egress, nextHop := match[1], match[2], match[3]
	family, protocol, source, destination := match[4], match[5], match[6], match[7]
	portText, flags, uuid := match[8], match[9], match[10]
	if ingress != rule.Device || egress != rule.CurrentGateway.Device || family != rule.Family ||
		protocol != rule.Protocol || uuid != rule.UUID || (protocol == "tcp") != (flags != "") {
		return false
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	return err == nil && uint16(port) == rule.DestinationPort &&
		exactPFAddress(nextHop, egress) == rule.CurrentGateway.NextHop &&
		exactPFAddress(source, "") == rule.Source && exactPFAddress(destination, "") == rule.Destination
}

func exactPFAddress(value, device string) netip.Addr {
	if prefix, err := netip.ParsePrefix(value); err == nil && prefix.IsSingleIP() {
		return prefix.Addr()
	}
	address, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Addr{}
	}
	if zone := address.Zone(); zone != "" {
		if zone != device || !address.IsLinkLocalUnicast() {
			return netip.Addr{}
		}
		return address.WithZone("")
	}
	return address
}

func hashObservation(data string) string {
	digest := sha256.Sum256([]byte(data))
	return hex.EncodeToString(digest[:])
}

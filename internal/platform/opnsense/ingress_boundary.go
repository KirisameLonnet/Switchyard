package opnsense

import (
	"net/netip"
	"regexp"
	"strings"

	"switchyard/internal/domain"
)

var exactIngressDrop = regexp.MustCompile(`^block drop in(?: log)? quick on ([a-zA-Z0-9_-]+) (inet6?) from (\S+) to any label "[a-f0-9-]{32,36}"(?: ridentifier [0-9]+)?$`)

// PF prints rule direction, interface, optional route and family in order.
// We use only these fields and a literal source to prove a pass disjoint.
var orderedPass = regexp.MustCompile(
	`^pass(?: (in|out))?(?: log)?(?: quick)?(?: on (! )?([a-zA-Z0-9_-]+))?` +
		`(?: (?:route-to|reply-to) \([a-zA-Z0-9_-]+ [^ )]+\))?(?: (inet6?))?` +
		`(?: proto [a-zA-Z0-9_-]+)?(?: from (! )?(\S+)(?: |$)| all(?: |$))`,
)

type ingressBoundary struct {
	device string
	groups map[string]bool
	source netip.Addr
	allows []domain.OPNsenseFilterRule
}

func (b ingressBoundary) authorizedOrder(root string) bool {
	return b.checkOrder(root, false)
}

// A disabled owned pass must leave the same explicit source boundary in
// charge. No other applicable pass or anchor may precede that boundary.
func (b ingressBoundary) protectedOrder(root string) bool {
	return b.checkOrder(root, true)
}

func (b ingressBoundary) checkOrder(root string, protected bool) bool {
	if len(b.allows) == 0 {
		return false
	}
	family := "inet"
	if b.source.Is6() {
		family = "inet6"
	}
	owned := make(map[string]domain.OPNsenseFilterRule, len(b.allows))
	for _, rule := range b.allows {
		if _, duplicate := owned[rule.UUID]; duplicate || !rule.Valid() || rule.Source != b.source || rule.Device != b.device {
			return false
		}
		owned[rule.UUID] = rule
	}
	if protected {
		clear(owned)
	}
	for line := range strings.SplitSeq(root, "\n") {
		line = strings.TrimSpace(line)
		if drop := exactIngressDrop.FindStringSubmatch(line); drop != nil && drop[1] == b.device &&
			drop[2] == family && exactPFAddress(drop[3], "") == b.source {
			return len(owned) == 0
		}
		if line == "" || line == "scrub in all fragment reassemble" || strings.HasPrefix(line, "block ") {
			continue
		}
		if active := exactRouteTo.FindStringSubmatch(line); active != nil {
			if rule, found := owned[active[10]]; found && matchActiveRule(line, rule) {
				delete(owned, rule.UUID)
				continue
			}
		}
		if !b.passIsDisjoint(line, family) {
			return false
		}
	}
	return false
}

func (b ingressBoundary) passIsDisjoint(line, family string) bool {
	pass := orderedPass.FindStringSubmatch(line)
	if pass == nil {
		return false
	}
	if pass[1] == "out" || pass[4] != "" && pass[4] != family {
		return true
	}
	if device := pass[3]; device != "" {
		deviceMatches := device == b.device || b.groups[device] || device == "all"
		if deviceMatches == (pass[2] != "") {
			return true
		}
	}
	if source := pass[6]; source != "" {
		if prefix, err := netip.ParsePrefix(source); err == nil {
			return prefix.Contains(b.source) == (pass[5] != "")
		}
		if address, err := netip.ParseAddr(source); err == nil && !address.Is4In6() && address.Zone() == "" {
			return (address == b.source) == (pass[5] != "")
		}
	}
	return false
}

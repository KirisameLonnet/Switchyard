package opnsense

import (
	"net/netip"
	"strings"

	"switchyard/internal/domain"
)

// drainedOPNsensePolicyStates distinguishes a readable PF state table from
// one that may still carry a predecessor route-to decision. Existing external
// states are never killed. Ambiguous translation is treated as still active.
func drainedOPNsensePolicyStates(raw string, predecessor domain.OPNsensePolicyProgram) (bool, bool) {
	type routeScope struct {
		source       netip.Addr
		destinations []netip.Prefix
		gateway      domain.OPNsenseGateway
	}
	var routes []routeScope
	for _, rule := range predecessor.Rules {
		if rule.Action == domain.ActionRoute {
			if rule.Gateway == nil || !rule.Source.IsValid() || len(rule.Destinations) == 0 {
				return false, false
			}
			routes = append(routes, routeScope{rule.Source.Addr(), rule.Destinations, *rule.Gateway})
		}
	}
	if len(routes) == 0 {
		return true, true
	}
	var source, target [2]netip.Addr
	var identity []string
	var state, translated bool
	drained := true
	finish := func() bool {
		if !state {
			return true
		}
		if identity == nil {
			return false
		}
		if identity[3] != "route-to" && identity[3] != "gateway" {
			return true
		}
		value, device, found := strings.Cut(identity[4], "@")
		if !found || !exactPFAddress(value, device).IsValid() {
			return false
		}
		hop := exactPFAddress(value, device)
		for _, route := range routes {
			if route.gateway.Device != device || route.gateway.NextHop != hop {
				continue
			}
			if source[0] != route.source && source[1] != route.source && !translated {
				continue
			}
			for _, destination := range route.destinations {
				if destination.Contains(target[0]) || destination.Contains(target[1]) || translated {
					drained = false
					break
				}
			}
		}
		return true
	}
	for line := range strings.SplitSeq(raw, "\n") {
		if line == "" {
			continue
		}
		if text := strings.TrimLeft(line, " \t"); text != line {
			if !state {
				return false, false
			}
			if strings.HasPrefix(text, "id:") {
				if identity != nil {
					return false, false
				}
				identity = pfStateIdentity.FindStringSubmatch(text)
				if identity == nil || identity[3] == "" && len(strings.Fields(text)) != 4 {
					return false, false
				}
			}
			continue
		}
		if !finish() {
			return false, false
		}
		tuple := pfStateTuple.FindStringSubmatch(line)
		if tuple == nil {
			return false, false
		}
		left, right := parsePFStateHost(tuple[3]), parsePFStateHost(tuple[6])
		leftStack, rightStack := parsePFStateHost(tuple[4]), parsePFStateHost(tuple[7])
		if !left.IsValid() || !right.IsValid() || tuple[4] != "" && !leftStack.IsValid() || tuple[7] != "" && !rightStack.IsValid() {
			return false, false
		}
		source, target = [2]netip.Addr{left.Addr(), leftStack.Addr()}, [2]netip.Addr{right.Addr(), rightStack.Addr()}
		if tuple[5] == "<-" {
			source, target = target, source
		}
		state, translated, identity = true, tuple[4] != "" || tuple[7] != "", nil
	}
	if !finish() {
		return false, false
	}
	return drained, true
}

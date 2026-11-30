package opnsense

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"switchyard/internal/domain"
)

// The pinned pfctl renders the wire and, when translated, stack endpoints.
// It prints IPv6 ports after the address in brackets.
var pfStateTuple = regexp.MustCompile(`^(\S+) (\S+) (\S+)(?: \((\S+)\))? (->|<-) (\S+)(?: \((\S+)\))? {2,}\S.*$`)
var pfStateIdentity = regexp.MustCompile(`^id: ([a-f0-9]{16}) creatorid: ([a-f0-9]{8})(?: (route-to|dup-to|reply-to|gateway): (\S+))?(?: .*|$)$`)

type scopedPFState struct {
	id, creatorID string
	route         string
	device        string
	hop           netip.Addr
}

type stateSelector struct {
	protocol    string
	source      netip.Addr
	destination netip.AddrPort
}

type pfStateFlow struct {
	protocol    string
	source      netip.AddrPort
	destination netip.AddrPort
}

type pendingPFState struct {
	flow     pfStateFlow
	rule     domain.OPNsenseFilterRule
	inbound  bool
	identity string
	original string
}

// managedGatewayStates accepts existing states only for the exact published
// traffic class and one of its observed route-to choices. Other flows are
// left alone. A state established under a broader earlier policy is a conflict.
func managedGatewayStates(raw string, rules []domain.OPNsenseRuleEvidence) ([]scopedPFState, bool) {
	return managedGatewayStateSelection(raw, rules, false)
}

func managedGatewayStateSelection(raw string, rules []domain.OPNsenseRuleEvidence, includeEgress bool) ([]scopedPFState, bool) {
	managed := make(map[netip.Addr]bool, len(rules))
	allowed := make(map[stateSelector]domain.OPNsenseFilterRule, len(rules))
	for _, proof := range rules {
		rule := proof.Rule
		if !proof.Valid() {
			return nil, false
		}
		key := stateSelector{rule.Protocol, rule.Source, netip.AddrPortFrom(rule.Destination, rule.DestinationPort)}
		if _, duplicate := allowed[key]; duplicate {
			return nil, false
		}
		managed[rule.Source] = true
		allowed[key] = rule
	}
	var selected []scopedPFState
	ingress := make(map[pfStateFlow]string)
	type egressState struct {
		flow   pfStateFlow
		device string
	}
	var egress []egressState
	var pending *pendingPFState
	finish := func() bool {
		if pending == nil {
			return true
		}
		state, ok := pending.validate()
		if !ok {
			return false
		}
		if pending.inbound {
			if ingress[pending.flow] != "" {
				return false
			}
			selected = append(selected, state)
			ingress[pending.flow] = state.device
		} else {
			egress = append(egress, egressState{pending.flow, pending.original})
			if includeEgress {
				selected = append(selected, state)
			}
		}
		pending = nil
		return true
	}
	for line := range strings.SplitSeq(raw, "\n") {
		if line == "" {
			continue
		}
		if trimmed := strings.TrimLeft(line, " \t"); trimmed != line {
			if pending != nil {
				if strings.HasPrefix(trimmed, "id:") && pending.identity == "" {
					pending.identity = trimmed
				}
				if original, ok := strings.CutPrefix(trimmed, "origif: "); ok && pending.original == "" {
					pending.original = original
				}
			}
			continue
		}
		if !finish() {
			return nil, false
		}
		tuple := pfStateTuple.FindStringSubmatch(line)
		if tuple == nil {
			return nil, false
		}
		left, right := parsePFStateHost(tuple[3]), parsePFStateHost(tuple[6])
		leftStack, rightStack := parsePFStateHost(tuple[4]), parsePFStateHost(tuple[7])
		if !left.IsValid() || !right.IsValid() || tuple[4] != "" && !leftStack.IsValid() || tuple[7] != "" && !rightStack.IsValid() {
			return nil, false
		}
		if !managed[left.Addr()] && !managed[right.Addr()] && !managed[leftStack.Addr()] && !managed[rightStack.Addr()] {
			continue
		}
		inbound := tuple[5] == "<-"
		source, target := left, right
		if inbound {
			source, target = right, left
		}
		rule, ok := allowed[stateSelector{tuple[2], source.Addr(), target}]
		if !ok || managed[target.Addr()] || tuple[4] != "" || tuple[7] != "" ||
			inbound && tuple[1] != "all" && tuple[1] != rule.Device ||
			!inbound && tuple[1] != "all" && tuple[1] != rule.CurrentGateway.Device && tuple[1] != rule.TargetGateway.Device {
			return nil, false
		}
		pending = &pendingPFState{rule: rule, flow: pfStateFlow{tuple[2], source, target}, inbound: inbound}
	}
	if !finish() {
		return nil, false
	}
	for _, paired := range egress {
		if ingress[paired.flow] != paired.device {
			return nil, false
		}
	}
	return selected, true
}

func (p pendingPFState) validate() (scopedPFState, bool) {
	var empty scopedPFState
	match := pfStateIdentity.FindStringSubmatch(p.identity)
	if match == nil {
		return empty, false
	}
	allowed := p.rule
	if !p.inbound {
		return scopedPFState{id: match[1], creatorID: match[2]}, match[3] == "" && (p.original == allowed.CurrentGateway.Device || p.original == allowed.TargetGateway.Device)
	}
	if match[3] != "route-to" || p.original != allowed.Device {
		return empty, false
	}
	value, device, found := strings.Cut(match[4], "@")
	hop := exactPFAddress(value, device)
	if !found || !hop.IsValid() ||
		!(allowed.CurrentGateway.Device == device && allowed.CurrentGateway.NextHop == hop ||
			allowed.TargetGateway.Device == device && allowed.TargetGateway.NextHop == hop) {
		return empty, false
	}
	return scopedPFState{id: match[1], creatorID: match[2], route: match[4], device: device, hop: hop}, true
}

func parsePFStateHost(host string) netip.AddrPort {
	if address, err := netip.ParseAddr(host); err == nil && !address.Is4In6() && address.Zone() == "" {
		return netip.AddrPortFrom(address, 0)
	}
	if portAt := strings.IndexByte(host, '['); portAt > 0 && strings.HasSuffix(host, "]") {
		port, err := strconv.ParseUint(host[portAt+1:len(host)-1], 10, 16)
		address, parseErr := netip.ParseAddr(host[:portAt])
		if err == nil && parseErr == nil && address.Is6() && !address.Is4In6() && address.Zone() == "" {
			return netip.AddrPortFrom(address, uint16(port))
		}
	}
	if address, err := netip.ParseAddrPort(host); err == nil && address.Addr().Is4() {
		return address
	}
	return netip.AddrPort{}
}

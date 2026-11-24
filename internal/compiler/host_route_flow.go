package compiler

import (
	"net/netip"
	"slices"

	"switchyard/internal/domain"
)

const maxHostRoutePairs = 2048

type hostRouteFlow struct {
	subject     string
	rule        string
	egress      string
	ingress     string
	source      netip.Addr
	destination netip.Addr
}

type hostRoutePolicy struct {
	defaultAction domain.Action
	rules         []domain.Rule
	destinations  []netip.Addr
}

func hostRouteUnsupported(field, reason string) error {
	return CompileDiagnostic{Code: "unsupported-capability", Field: field, Details: reason}
}

// loadHostRoutePolicy bounds the exact pair classification work across all
// nodes. Outside the finite routed destinations the default is block.
func loadHostRoutePolicy(policy domain.Policy, sourceCount int) (hostRoutePolicy, error) {
	var empty hostRoutePolicy
	rules, err := orderedPolicyRules(policy)
	if err != nil {
		return empty, CompileDiagnostic{Code: "invalid-intent", Field: "intent", Details: err.Error()}
	}
	if policy.Default.Kind != domain.ActionBlock {
		return empty, hostRouteUnsupported("intent.defaultAction", "this routed backend requires a blocked default")
	}
	destinations := make(map[netip.Addr]struct{})
	var matchCost int64
	for _, rule := range rules {
		field := "intent.rules." + rule.ID
		if len(rule.Match.Protocols) != 0 || len(rule.Match.DestinationPorts) != 0 {
			return empty, hostRouteUnsupported(field, "this routed backend supports address-only policy rules")
		}
		matchCost += int64(1 + 2*len(rule.Match.Sources) + 2*len(rule.Match.Destinations))
		if rule.Action.Kind == domain.ActionBlock {
			continue
		}
		if len(rule.Action.Alternatives) != 0 || rule.Match.NegateDestinations || len(rule.Match.Destinations) == 0 {
			return empty, hostRouteUnsupported(field, "each routed rule needs an explicit finite set of destinations and one egress")
		}
		for _, prefix := range rule.Match.Destinations {
			if !routeHost(prefix) {
				return empty, hostRouteUnsupported(field, "each routed destination must be an exact unicast host")
			}
			destinations[prefix.Addr()] = struct{}{}
			if len(destinations) > maxHostRoutePairs {
				return empty, hostRouteUnsupported(field, "routed destination limit exceeded")
			}
		}
	}
	if len(destinations) == 0 || sourceCount == 0 || sourceCount > maxHostRoutePairs/len(destinations) ||
		matchCost*int64(sourceCount*len(destinations)) > maxImpactWork {
		return empty, hostRouteUnsupported("inventory.ingress", "this routed backend needs a bounded set of sources and destinations")
	}
	ordered := make([]netip.Addr, 0, len(destinations))
	for destination := range destinations {
		ordered = append(ordered, destination)
	}
	slices.SortFunc(ordered, netip.Addr.Compare)
	return hostRoutePolicy{defaultAction: *policy.Default, rules: rules, destinations: ordered}, nil
}

func (policy hostRoutePolicy) flows(sources []domain.LinuxForwardBlock) ([]hostRouteFlow, error) {
	result := make([]hostRouteFlow, 0)
	for _, source := range sources {
		if !routeHost(source.Source) {
			return nil, hostRouteUnsupported("inventory.ingress.sources", "this routed backend needs exact ingress host addresses")
		}
		ip := source.Source.Addr()
		for _, destination := range policy.destinations {
			if ip.BitLen() != destination.BitLen() {
				continue
			}
			action, rule, err := matchedPolicyAction(policy.defaultAction, policy.rules, domain.Flow{Source: ip, Destination: destination})
			if err != nil {
				return nil, hostRouteUnsupported("intent.rules."+rule, "an address predicate prevents a complete forwarding decision")
			}
			if action.Kind == domain.ActionRoute {
				result = append(result, hostRouteFlow{
					subject: source.SubjectID, rule: rule, egress: action.Egress, ingress: source.Interface,
					source: ip, destination: destination,
				})
			}
		}
	}
	return result, nil
}

func routeHost(prefix netip.Prefix) bool {
	addr := prefix.Addr()
	return prefix.IsValid() && prefix.Bits() == addr.BitLen() && addr.IsGlobalUnicast() && validAddress(addr)
}

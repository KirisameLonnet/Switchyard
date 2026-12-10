package compiler

import (
	"net/netip"
	"slices"

	"switchyard/internal/domain"
)

const maxHostRoutePairs = 2048

type hostRouteFlow struct {
	subject string
	rule    string
	// approved is the ordered candidate list exactly as the policy wrote it.
	// egress may later be narrowed to the candidate this version selects, so
	// the selector must read approved, never egress plus alternatives.
	approved        []string
	egress          string
	alternatives    []string
	ingress         string
	source          netip.Addr
	sourceLast      netip.Addr
	destination     netip.Addr
	destinationLast netip.Addr
	packets         *PacketClass
	transport       *domain.LinuxRoutedTransport
}

type hostRoutePolicy struct {
	defaultAction domain.Action
	rules         []domain.Rule
	destinations  []netip.Addr
	schema        string
}

func hostRouteUnsupported(field, reason string) error {
	return CompileDiagnostic{Code: "unsupported-capability", Field: field, Details: reason}
}

// loadHostRoutePolicy bounds the exact pair classification work across all
// nodes. Outside the finite routed destinations the default is block.
func loadHostRoutePolicy(policy domain.Policy, sourceCount int, planSchema string) (hostRoutePolicy, error) {
	var empty hostRoutePolicy
	rules, err := orderedPolicyRules(policy)
	if err != nil {
		return empty, CompileDiagnostic{Code: "invalid-intent", Field: "intent", Details: err.Error()}
	}
	if policy.Default.Kind != domain.ActionBlock {
		return empty, hostRouteUnsupported("intent.defaultAction", "this routed backend requires a blocked default")
	}
	destinations := make(map[netip.Prefix]struct{})
	withRanges := planSchema == LinuxDestinationRangePlanSchema || supportsSourceRanges(planSchema)
	var matchCost int64
	for _, rule := range rules {
		field := "intent.rules." + rule.ID
		if planSchema == LinuxHostPlanSchema && (len(rule.Match.Protocols) != 0 || len(rule.Match.DestinationPorts) != 0) {
			return empty, hostRouteUnsupported(field, "this routed backend supports address-only policy rules")
		}
		matchCost += int64(1 + 2*len(rule.Match.Sources) + 2*len(rule.Match.Destinations))
		if rule.Action.Kind == domain.ActionBlock {
			continue
		}
		if len(rule.Action.Alternatives) != 0 && !supportsHostEgressChoices(planSchema) || rule.Match.NegateDestinations || len(rule.Match.Destinations) == 0 {
			return empty, hostRouteUnsupported(field, "each routed rule needs explicit destinations and egress choices supported by its Linux profile")
		}
		for _, prefix := range rule.Match.Destinations {
			if withRanges && !routedUnicastPrefix(prefix) {
				return empty, hostRouteUnsupported(field, "routed destinations must be wholly inside ordinary unicast space")
			}
			if !withRanges && !routeHost(prefix) {
				return empty, hostRouteUnsupported(field, "each routed destination must be an exact unicast host")
			}
			destinations[prefix] = struct{}{}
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
		ordered = append(ordered, destination.Addr())
	}
	slices.SortFunc(ordered, netip.Addr.Compare)
	return hostRoutePolicy{defaultAction: *policy.Default, rules: rules, destinations: ordered, schema: planSchema}, nil
}

func (policy hostRoutePolicy) flows(sources []domain.LinuxForwardBlock) ([]hostRouteFlow, error) {
	if policy.schema != LinuxHostPlanSchema {
		return policy.transportFlows(sources)
	}
	result := make([]hostRouteFlow, 0)
	for _, source := range sources {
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
					subject: source.SubjectID, rule: rule, approved: append([]string{action.Egress}, action.Alternatives...),
					egress: action.Egress, ingress: source.Interface,
					source: ip, destination: destination,
				})
			}
		}
	}
	return result, nil
}

func (policy hostRoutePolicy) transportFlows(sources []domain.LinuxForwardBlock) ([]hostRouteFlow, error) {
	var flows []hostRouteFlow
	work := 0
	for _, source := range sources {
		classes, err := ClassifyPolicyTraffic(domain.Policy{Default: &policy.defaultAction, Rules: policy.rules}, source.Source)
		if err != nil {
			return nil, err
		}
		work += len(classes)
		if work > maxImpactClasses {
			return nil, ErrPolicyClassLimit
		}
		for _, class := range classes {
			if class.Action == nil {
				return nil, hostRouteUnsupported("intent.rules."+class.RuleID, class.Diagnostic)
			}
			if class.Action.Kind != domain.ActionRoute {
				continue
			}
			sourceLast, destinationLast := nonSingleAddressBound(class.Source), nonSingleAddressBound(class.Destination)
			if class.Ports == nil || sourceLast.IsValid() && !supportsSourceRanges(policy.schema) ||
				destinationLast.IsValid() && policy.schema == LinuxTransportPlanSchema {
				return nil, hostRouteUnsupported("intent.rules."+class.RuleID, "this Linux profile requires TCP or UDP and address bounds inside its capabilities")
			}
			for _, protocol := range class.Protocols {
				if linuxTransportProtocolName(uint8(protocol)) == "" {
					return nil, hostRouteUnsupported("intent.rules."+class.RuleID, "this Linux backend supports TCP and UDP routing selectors")
				}
				packet := class.PacketClass
				packet.Protocols = []uint16{protocol}
				flows = append(flows, hostRouteFlow{subject: source.SubjectID, rule: class.RuleID,
					approved: append([]string{class.Action.Egress}, class.Action.Alternatives...),
					egress:   class.Action.Egress, alternatives: class.Action.Alternatives,
					ingress: source.Interface, source: class.Source.First, sourceLast: sourceLast,
					destination: class.Destination.First, destinationLast: destinationLast,
					packets: &packet, transport: &domain.LinuxRoutedTransport{Protocol: uint8(protocol), First: class.Ports.First, Last: class.Ports.Last}})
				if len(flows) > maxHostRoutePairs {
					return nil, ErrPolicyClassLimit
				}
			}
		}
	}
	return flows, nil
}

func nonSingleAddressBound(class AddressClass) netip.Addr {
	if class.First == class.Last {
		return netip.Addr{}
	}
	return class.Last
}

func routedUnicastPrefix(prefix netip.Prefix) bool {
	return prefix.IsValid() && prefix == prefix.Masked() && domain.ValidLinuxUnicastRange(prefix.Addr(), domain.LastPrefixAddress(prefix))
}

func routeHost(prefix netip.Prefix) bool {
	addr := prefix.Addr()
	return prefix.IsValid() && prefix.Bits() == addr.BitLen() && addr.IsGlobalUnicast() && validAddress(addr)
}

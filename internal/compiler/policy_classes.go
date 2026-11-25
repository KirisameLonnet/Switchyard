package compiler

import (
	"errors"
	"net/netip"
	"slices"

	"switchyard/internal/domain"
)

var ErrPolicyClassLimit = errors.New("policy traffic classes exceed the compilation budget")

type AddressClass struct {
	First netip.Addr `json:"first"`
	Last  netip.Addr `json:"last"`
}

type PacketClass struct {
	Source      AddressClass      `json:"source"`
	Destination AddressClass      `json:"destination"`
	Protocols   []uint16          `json:"protocols"`
	Ports       *domain.PortRange `json:"destinationPorts,omitempty"`
}

type PolicyTrafficClass struct {
	PacketClass
	RuleID     string         `json:"ruleId,omitempty"`
	Action     *domain.Action `json:"action,omitempty"`
	Diagnostic string         `json:"diagnostic,omitempty"`
}

// ClassifyPolicyTraffic partitions all concrete packets from an authorized
// source prefix. Each class shares the same first matching rule and action.
// Routing still needs a proof for the whole class and each candidate exit.
func ClassifyPolicyTraffic(policy domain.Policy, source netip.Prefix) ([]PolicyTrafficClass, error) {
	if !source.IsValid() || !validAddress(source.Addr()) || source != source.Masked() {
		return nil, CompileDiagnostic{Code: "ambiguous-identity", Field: "inventory.ingress.sources", Details: "source prefix must be canonical"}
	}
	rules, err := orderedPolicyRules(policy)
	if err != nil {
		return nil, CompileDiagnostic{Code: "invalid-intent", Field: "intent", Details: err.Error()}
	}
	predicates, ok := collectPolicyPredicates(nil, rules, *policy.Default, *policy.Default)
	if !ok {
		return nil, ErrPolicyClassLimit
	}
	minimum := netip.IPv4Unspecified()
	if source.Addr().Is6() {
		minimum = netip.IPv6Unspecified()
	}
	family := netip.PrefixFrom(minimum, 0)
	sources := addressClassesWithin(predicates.sources, source, minimum)
	destinations := addressClassesWithin(predicates.destinations, family, minimum)
	protocols := fullProtocolClasses(predicates.protocols)
	var transportClasses int64
	for _, group := range protocols {
		transportClasses++
		if hasPorts(uint8(group[0])) {
			transportClasses += int64(len(predicates.ports) - 1)
		}
	}
	count := int64(len(sources)) * int64(len(destinations)) * transportClasses
	if count == 0 || count > maxImpactClasses || predicates.cost > maxImpactWork/count {
		return nil, ErrPolicyClassLimit
	}
	classes := make([]PolicyTrafficClass, 0, count)
	for _, source := range sources {
		for _, destination := range destinations {
			for _, group := range protocols {
				protocol := uint8(group[0])
				base := PolicyTrafficClass{PacketClass: PacketClass{Source: source, Destination: destination, Protocols: group}}
				flow := domain.Flow{Source: source.First, Destination: destination.First, Protocol: &protocol}
				if !hasPorts(protocol) {
					classes = append(classes, evaluateTrafficClass(base, flow, *policy.Default, rules))
					continue
				}
				for index, first := range predicates.ports {
					last := uint16(65535)
					if index+1 < len(predicates.ports) {
						last = predicates.ports[index+1] - 1
					}
					base.Ports = &domain.PortRange{First: first, Last: last}
					flow.DestinationPort = &first
					classes = append(classes, evaluateTrafficClass(base, flow, *policy.Default, rules))
				}
			}
		}
	}
	return classes, nil
}

func addressClassesWithin(prefixes []netip.Prefix, bounds netip.Prefix, minimum netip.Addr) []AddressClass {
	cuts := addressCutPoints(prefixes, minimum)
	start, end := bounds.Addr(), domain.LastPrefixAddress(bounds)
	cuts = slices.DeleteFunc(cuts, func(address netip.Addr) bool {
		return address.Compare(start) <= 0 || address.Compare(end) > 0
	})
	cuts = append([]netip.Addr{start}, cuts...)
	classes := make([]AddressClass, 0, len(cuts))
	for i, first := range cuts {
		if !validAddress(first) {
			continue
		}
		last := end
		if i+1 < len(cuts) {
			last = cuts[i+1].Prev()
		}
		classes = append(classes, AddressClass{First: first, Last: last})
	}
	return classes
}

func fullProtocolClasses(explicit [256]bool) [][]uint16 {
	var remainder [2]int
	remainder[0], remainder[1] = -1, -1
	groups := make([][]uint16, 0, len(explicit))
	for number, listed := range explicit {
		if listed {
			groups = append(groups, []uint16{uint16(number)})
			continue
		}
		index := 0
		if hasPorts(uint8(number)) {
			index = 1
		}
		if remainder[index] < 0 {
			remainder[index] = len(groups)
			groups = append(groups, nil)
		}
		group := remainder[index]
		groups[group] = append(groups[group], uint16(number))
	}
	return groups
}

func evaluateTrafficClass(class PolicyTrafficClass, flow domain.Flow, defaultAction domain.Action, rules []domain.Rule) PolicyTrafficClass {
	action, rule, err := matchedPolicyAction(defaultAction, rules, flow)
	class.RuleID = rule
	class.Protocols = slices.Clone(class.Protocols)
	if err != nil {
		class.Diagnostic = err.Error()
		return class
	}
	action.Alternatives = slices.Clone(action.Alternatives)
	class.Action = &action
	return class
}

package compiler

import (
	"net/netip"
	"slices"

	"switchyard/internal/domain"
)

// PolicyImpact describes the behavior of the resolved policies for concrete
// IP, protocol, and transport port values. A class is defined by predicate
// boundaries in both inputs. The counts do not estimate traffic volumes.
type PolicyImpact struct {
	Status             string
	Classes            uint32
	Changed            uint32
	Indeterminate      uint32
	FirstChange        *PolicyImpactWitness
	FirstIndeterminate *PolicyImpactWitness
}

const (
	PolicyImpactComplete      = "complete"
	PolicyImpactIndeterminate = "indeterminate"
	PolicyImpactLimit         = "limit-exceeded"
	maxImpactPredicates       = 32768
	maxImpactClasses          = 32768
	maxImpactWork             = 16_000_000
)

type PolicyImpactWitness struct {
	Flow      domain.Flow
	Baseline  PolicyImpactOutcome
	Candidate PolicyImpactOutcome
}

type PolicyImpactOutcome struct {
	RuleID string
	Action *domain.Action
}

type policyPredicates struct {
	sources, destinations []netip.Prefix
	protocols             [256]bool
	ports                 []uint16
	cost                  int64
}

// ComparePolicyImpact checks both orders and every address, protocol and port
// class induced by the matches. It compares the complete action, including
// fallback order, without presuming an egress health state. A missing packet
// field required by the policy makes the class indeterminate.
func ComparePolicyImpact(baseline, candidate domain.Policy) (PolicyImpact, error) {
	before, err := orderedPolicyRules(baseline)
	if err != nil {
		return PolicyImpact{}, err
	}
	after, err := orderedPolicyRules(candidate)
	if err != nil {
		return PolicyImpact{}, err
	}
	predicates, ok := collectPolicyPredicates(before, after, *baseline.Default, *candidate.Default)
	if !ok {
		return PolicyImpact{Status: PolicyImpactLimit}, nil
	}
	protocols := protocolRepresentatives(predicates.protocols)
	var sourceClasses, destinationClasses [2][]netip.Addr
	var total, protocolsAndPorts int64
	for _, protocol := range protocols {
		protocolsAndPorts++
		if hasPorts(protocol) {
			protocolsAndPorts += int64(len(predicates.ports) - 1)
		}
	}
	for i, minimum := range []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()} {
		sourceClasses[i] = addressRepresentatives(predicates.sources, minimum)
		destinationClasses[i] = addressRepresentatives(predicates.destinations, minimum)
		total += int64(len(sourceClasses[i])) * int64(len(destinationClasses[i])) * protocolsAndPorts
	}
	if total > maxImpactClasses || predicates.cost > maxImpactWork/total {
		return PolicyImpact{Status: PolicyImpactLimit}, nil
	}
	result := PolicyImpact{Status: PolicyImpactComplete}
	for family, sources := range sourceClasses {
		for _, source := range sources {
			for _, destination := range destinationClasses[family] {
				for _, protocol := range protocols {
					flow := domain.Flow{Source: source, Destination: destination, Protocol: &protocol}
					if hasPorts(protocol) {
						for _, port := range predicates.ports {
							flow.DestinationPort = &port
							compareFlowImpact(&result, *baseline.Default, *candidate.Default, before, after, flow)
						}
					} else {
						compareFlowImpact(&result, *baseline.Default, *candidate.Default, before, after, flow)
					}
				}
			}
		}
	}
	return result, nil
}

func collectPolicyPredicates(before, after []domain.Rule, baselineDefault, candidateDefault domain.Action) (policyPredicates, bool) {
	maxAlternatives := max(len(baselineDefault.Alternatives), len(candidateDefault.Alternatives))
	p := policyPredicates{ports: []uint16{0}, cost: 1}
	for _, rules := range [][]domain.Rule{before, after} {
		for _, rule := range rules {
			match := rule.Match
			// A negated address match may read the prefix list twice.
			p.cost += int64(1 + 2*len(match.Sources) + 2*len(match.Destinations) +
				len(match.Protocols) + 2*len(match.DestinationPorts))
			if p.cost > maxImpactPredicates {
				return policyPredicates{}, false
			}
			maxAlternatives = max(maxAlternatives, len(rule.Action.Alternatives))
			p.sources = append(p.sources, match.Sources...)
			p.destinations = append(p.destinations, match.Destinations...)
			for _, protocol := range match.Protocols {
				p.protocols[protocol] = true
			}
			for _, ports := range match.DestinationPorts {
				p.ports = append(p.ports, ports.First)
				if ports.Last != 65535 {
					p.ports = append(p.ports, ports.Last+1)
				}
			}
		}
	}
	p.cost += int64(maxAlternatives)
	slices.Sort(p.ports)
	p.ports = slices.Compact(p.ports)
	return p, true
}

// Unlisted protocol numbers are indistinguishable from one another in the
// predicates if they have the same transport port semantics.
func protocolRepresentatives(listed [256]bool) []uint8 {
	var generic, transport bool
	protocols := make([]uint8, 0, len(listed))
	for number, explicit := range listed {
		protocol := uint8(number)
		if explicit || (hasPorts(protocol) && !transport) || (!hasPorts(protocol) && !generic) {
			protocols = append(protocols, protocol)
		}
		if !explicit && hasPorts(protocol) {
			transport = true
		}
		if !explicit && !hasPorts(protocol) {
			generic = true
		}
	}
	return protocols
}

func addressRepresentatives(prefixes []netip.Prefix, minimum netip.Addr) []netip.Addr {
	cuts := addressCutPoints(prefixes, minimum)
	return slices.DeleteFunc(cuts, func(addr netip.Addr) bool { return !validAddress(addr) })
}

func addressCutPoints(prefixes []netip.Prefix, minimum netip.Addr) []netip.Addr {
	cuts := []netip.Addr{minimum}
	appendCuts := func(prefix netip.Prefix) {
		prefix = prefix.Masked()
		cuts = append(cuts, prefix.Addr())
		if next := finalPrefixAddress(prefix).Next(); next.IsValid() {
			cuts = append(cuts, next)
		}
	}
	for _, prefix := range prefixes {
		if prefix.Addr().BitLen() == minimum.BitLen() {
			appendCuts(prefix)
		}
	}
	if minimum.Is6() {
		// The IPv4-mapped IPv6 interval is outside the accepted Flow domain.
		// Splitting around it also preserves the following valid region.
		appendCuts(netip.MustParsePrefix("::ffff:0:0/96"))
	}
	slices.SortFunc(cuts, netip.Addr.Compare)
	return slices.Compact(cuts)
}

func finalPrefixAddress(prefix netip.Prefix) netip.Addr {
	address := prefix.Addr()
	bits := address.AsSlice()
	for bit := prefix.Bits(); bit < address.BitLen(); bit++ {
		bits[bit/8] |= 1 << (7 - bit%8)
	}
	last, _ := netip.AddrFromSlice(bits)
	return last
}

func compareFlowImpact(result *PolicyImpact, baseline, candidate domain.Action, before, after []domain.Rule, flow domain.Flow) {
	result.Classes++
	previous, previousRule, previousErr := matchedPolicyAction(baseline, before, flow)
	next, nextRule, nextErr := matchedPolicyAction(candidate, after, flow)
	if previousErr != nil || nextErr != nil {
		result.Status = PolicyImpactIndeterminate
		result.Indeterminate++
		if result.FirstIndeterminate == nil {
			result.FirstIndeterminate = newPolicyImpactWitness(flow, previous, next, previousRule, nextRule, previousErr, nextErr)
		}
		return
	}
	if !sameAction(previous, next) {
		result.Changed++
		if result.FirstChange == nil {
			result.FirstChange = newPolicyImpactWitness(flow, previous, next, previousRule, nextRule, nil, nil)
		}
	}
}

func newPolicyImpactWitness(flow domain.Flow, before, after domain.Action, beforeRule, afterRule string, beforeErr, afterErr error) *PolicyImpactWitness {
	outcome := func(action domain.Action, rule string, err error) PolicyImpactOutcome {
		if err != nil {
			return PolicyImpactOutcome{RuleID: rule}
		}
		action.Alternatives = slices.Clone(action.Alternatives)
		return PolicyImpactOutcome{RuleID: rule, Action: &action}
	}
	return &PolicyImpactWitness{Flow: flow, Baseline: outcome(before, beforeRule, beforeErr), Candidate: outcome(after, afterRule, afterErr)}
}

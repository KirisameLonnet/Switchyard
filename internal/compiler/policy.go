// Package compiler contains pure computations on fixed domain inputs.
package compiler

import (
	"fmt"
	"net/netip"
	"sort"

	"switchyard/internal/domain"
)

// EvaluatePolicy evaluates one already-bound policy. Availability must be a
// frozen caller-provided snapshot; false means unavailable and an absent target
// means unknown. Errors must not be treated as an executable decision.
// No result returned here establishes that a route is safe to install.
// A rule with unknown conditions cannot be skipped unless another condition
// definitely rules it out. Port conditions require TCP, UDP, or SCTP, and
// negated prefixes must include the flow's address family.
func EvaluatePolicy(policy domain.Policy, flow domain.Flow, availability map[string]bool) (domain.Decision, error) {
	if !validAddress(flow.Source) || !validAddress(flow.Destination) || flow.Source.BitLen() != flow.Destination.BitLen() {
		return domain.Decision{}, fmt.Errorf("invalid flow: source and destination must be valid and use the same address family")
	}
	if flow.DestinationPort != nil && (flow.Protocol == nil || !hasPorts(*flow.Protocol)) {
		return domain.Decision{}, fmt.Errorf("destination port requires TCP, UDP, or SCTP protocol")
	}
	rules, err := orderedPolicyRules(policy)
	if err != nil {
		return domain.Decision{}, err
	}
	action, ruleID, err := matchedPolicyAction(*policy.Default, rules, flow)
	if err != nil {
		return domain.Decision{}, err
	}
	return selectAction(action, availability, ruleID, ruleID == "")
}

func orderedPolicyRules(policy domain.Policy) ([]domain.Rule, error) {
	if policy.Default == nil {
		return nil, fmt.Errorf("invalid policy: default action is required")
	}
	if err := validateAction(*policy.Default); err != nil {
		return nil, fmt.Errorf("default action: %w", err)
	}
	rules := append([]domain.Rule(nil), policy.Rules...)
	seenIDs := make(map[string]bool, len(rules))
	seenOrders := make(map[int64]bool, len(rules))
	for _, rule := range rules {
		if rule.ID == "" || seenIDs[rule.ID] {
			return nil, fmt.Errorf("invalid rule ID %q: must be nonempty and unique", rule.ID)
		}
		if seenOrders[rule.Order] {
			return nil, fmt.Errorf("duplicate rule order %d", rule.Order)
		}
		seenIDs[rule.ID], seenOrders[rule.Order] = true, true
		if err := validateMatch(rule.Match); err != nil {
			return nil, fmt.Errorf("rule %q: %w", rule.ID, err)
		}
		if err := validateAction(rule.Action); err != nil {
			return nil, fmt.Errorf("rule %q: %w", rule.ID, err)
		}
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].Order < rules[j].Order })
	return rules, nil
}

// A nonempty returned ID identifies the selected rule or the rule at which
// matching became indeterminate. An empty ID identifies the default.
func matchedPolicyAction(defaultAction domain.Action, rules []domain.Rule, flow domain.Flow) (domain.Action, string, error) {
	for _, rule := range rules {
		matched, err := matches(rule.Match, flow)
		if err != nil {
			return domain.Action{}, rule.ID, fmt.Errorf("rule %q: %w", rule.ID, err)
		}
		if matched {
			return rule.Action, rule.ID, nil
		}
	}
	return defaultAction, "", nil
}

// UnknownEgressError identifies the first target whose availability is absent
// from the snapshot. Tried lists targets examined, including the unknown one.
// It reports uncertainty, not proof that the target is unreachable.
type UnknownEgressError struct {
	Target  string
	RuleID  string
	Default bool
	Tried   []string
}

func (e *UnknownEgressError) Error() string {
	if e.Default {
		return fmt.Sprintf("default action: availability of egress %q is unknown", e.Target)
	}
	return fmt.Sprintf("rule %q: availability of egress %q is unknown", e.RuleID, e.Target)
}

func validateAction(action domain.Action) error {
	switch action.Kind {
	case domain.ActionBlock:
		if action.Egress != "" || len(action.Alternatives) != 0 {
			return fmt.Errorf("block action cannot specify egress targets")
		}
	case domain.ActionRoute:
		if action.Egress == "" {
			return fmt.Errorf("route action requires an egress target")
		}
		seen := map[string]bool{action.Egress: true}
		for _, target := range action.Alternatives {
			if target == "" || seen[target] {
				return fmt.Errorf("alternative targets must be nonempty and unique")
			}
			seen[target] = true
		}
	default:
		return fmt.Errorf("unknown action %q", action.Kind)
	}
	return nil
}

func validateMatch(match domain.Match) error {
	if (match.NegateSources && len(match.Sources) == 0) || (match.NegateDestinations && len(match.Destinations) == 0) || (match.NegateProtocols && len(match.Protocols) == 0) || (match.NegateDestinationPorts && len(match.DestinationPorts) == 0) {
		return fmt.Errorf("cannot negate an empty match field")
	}
	for _, prefix := range append(append([]netip.Prefix(nil), match.Sources...), match.Destinations...) {
		if !prefix.IsValid() || !validAddress(prefix.Addr()) {
			return fmt.Errorf("invalid IP prefix")
		}
	}
	for _, port := range match.DestinationPorts {
		if port.First > port.Last {
			return fmt.Errorf("invalid destination port range")
		}
	}
	return nil
}

// A definite mismatch dominates an unknown field in a conjunction, regardless
// of the order in which fields are inspected. Otherwise unknown is an error.
func matches(match domain.Match, flow domain.Flow) (bool, error) {
	var unknown error
	if len(match.Sources) != 0 {
		if match.NegateSources && !hasFamily(match.Sources, flow.Source) {
			unknown = fmt.Errorf("negated sources lack a prefix for the flow address family")
		} else if containsIP(match.Sources, flow.Source) == match.NegateSources {
			return false, nil
		}
	}
	if len(match.Destinations) != 0 {
		if match.NegateDestinations && !hasFamily(match.Destinations, flow.Destination) {
			if unknown == nil {
				unknown = fmt.Errorf("negated destinations lack a prefix for the flow address family")
			}
		} else if containsIP(match.Destinations, flow.Destination) == match.NegateDestinations {
			return false, nil
		}
	}
	if len(match.Protocols) != 0 {
		if flow.Protocol == nil {
			if unknown == nil {
				unknown = fmt.Errorf("flow protocol is unknown")
			}
		} else {
			found := false
			for _, protocol := range match.Protocols {
				found = found || protocol == *flow.Protocol
			}
			if found == match.NegateProtocols {
				return false, nil
			}
		}
	}
	if len(match.DestinationPorts) != 0 {
		if flow.Protocol == nil || !hasPorts(*flow.Protocol) || flow.DestinationPort == nil {
			if unknown == nil {
				unknown = fmt.Errorf("destination port and TCP, UDP, or SCTP protocol are required")
			}
		} else {
			found := false
			for _, port := range match.DestinationPorts {
				found = found || (port.First <= *flow.DestinationPort && *flow.DestinationPort <= port.Last)
			}
			if found == match.NegateDestinationPorts {
				return false, nil
			}
		}
	}
	if unknown != nil {
		return false, unknown
	}
	return true, nil
}

// Mapped addresses and interface-scoped zones need normalization or interface
// context that this evaluator does not have; reject rather than guess.
func validAddress(address netip.Addr) bool {
	return address.IsValid() && !address.Is4In6() && address.Zone() == ""
}

func hasPorts(protocol uint8) bool {
	return protocol == 6 || protocol == 17 || protocol == 132
}

func hasFamily(prefixes []netip.Prefix, address netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Addr().BitLen() == address.BitLen() {
			return true
		}
	}
	return false
}

func containsIP(prefixes []netip.Prefix, address netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func selectAction(action domain.Action, availability map[string]bool, ruleID string, isDefault bool) (domain.Decision, error) {
	if action.Kind == domain.ActionBlock {
		return domain.Decision{RuleID: ruleID, Default: isDefault, Action: domain.ActionBlock, Reason: domain.ReasonBlocked}, nil
	}
	targets := append([]string{action.Egress}, action.Alternatives...)
	decision := domain.Decision{RuleID: ruleID, Default: isDefault, Action: domain.ActionBlock, Reason: domain.ReasonUnavailable}
	for _, target := range targets {
		decision.Tried = append(decision.Tried, target)
		available, present := availability[target]
		if !present {
			return domain.Decision{}, &UnknownEgressError{Target: target, RuleID: ruleID, Default: isDefault, Tried: decision.Tried}
		}
		if available {
			decision.Action, decision.Egress, decision.Reason = domain.ActionRoute, target, domain.ReasonRouted
			break
		}
	}
	return decision, nil
}

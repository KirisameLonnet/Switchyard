// Package compiler contains pure computations on fixed domain inputs.
package compiler

import (
	"fmt"
	"net/netip"
	"sort"

	"switchyard/internal/domain"
)

// EvaluatePolicy evaluates one already-bound policy. Availability must be a
// frozen caller-provided snapshot; a missing target is treated as unavailable.
// Errors mean invalid input and must not be treated as an executable decision.
// No result returned here establishes that a route is safe to install.
// Validation is conservative: every rule must have the flow fields it uses,
// even if an earlier rule would match. Port conditions require TCP, UDP, or
// SCTP, and negated prefixes must include the flow's address family.
func EvaluatePolicy(policy domain.Policy, flow domain.Flow, availability map[string]bool) (domain.Decision, error) {
	if !validAddress(flow.Source) || !validAddress(flow.Destination) || flow.Source.BitLen() != flow.Destination.BitLen() {
		return domain.Decision{}, fmt.Errorf("invalid flow: source and destination must be valid and use the same address family")
	}
	if flow.DestinationPort != nil && (flow.Protocol == nil || !hasPorts(*flow.Protocol)) {
		return domain.Decision{}, fmt.Errorf("destination port requires TCP, UDP, or SCTP protocol")
	}
	if policy.Default == nil {
		return domain.Decision{}, fmt.Errorf("invalid policy: default action is required")
	}
	if err := validateAction(*policy.Default); err != nil {
		return domain.Decision{}, fmt.Errorf("default action: %w", err)
	}
	rules := append([]domain.Rule(nil), policy.Rules...)
	seenIDs := make(map[string]bool, len(rules))
	seenOrders := make(map[int64]bool, len(rules))
	for _, rule := range rules {
		if rule.ID == "" || seenIDs[rule.ID] {
			return domain.Decision{}, fmt.Errorf("invalid rule ID %q: must be nonempty and unique", rule.ID)
		}
		if seenOrders[rule.Order] {
			return domain.Decision{}, fmt.Errorf("duplicate rule order %d", rule.Order)
		}
		seenIDs[rule.ID], seenOrders[rule.Order] = true, true
		if len(rule.Match.Protocols) != 0 && flow.Protocol == nil {
			return domain.Decision{}, fmt.Errorf("rule %q requires an unknown flow protocol", rule.ID)
		}
		if len(rule.Match.DestinationPorts) != 0 && (flow.Protocol == nil || !hasPorts(*flow.Protocol) || flow.DestinationPort == nil) {
			return domain.Decision{}, fmt.Errorf("rule %q requires a destination port and TCP, UDP, or SCTP protocol", rule.ID)
		}
		if err := validateMatch(rule.Match); err != nil {
			return domain.Decision{}, fmt.Errorf("rule %q: %w", rule.ID, err)
		}
		if rule.Match.NegateSources && !hasFamily(rule.Match.Sources, flow.Source) {
			return domain.Decision{}, fmt.Errorf("rule %q negates sources without a prefix for the flow address family", rule.ID)
		}
		if rule.Match.NegateDestinations && !hasFamily(rule.Match.Destinations, flow.Destination) {
			return domain.Decision{}, fmt.Errorf("rule %q negates destinations without a prefix for the flow address family", rule.ID)
		}
		if err := validateAction(rule.Action); err != nil {
			return domain.Decision{}, fmt.Errorf("rule %q: %w", rule.ID, err)
		}
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].Order < rules[j].Order })
	for _, rule := range rules {
		if matches(rule.Match, flow) {
			decision := selectAction(rule.Action, availability)
			decision.RuleID = rule.ID
			return decision, nil
		}
	}
	decision := selectAction(*policy.Default, availability)
	decision.Default = true
	return decision, nil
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

func matches(match domain.Match, flow domain.Flow) bool {
	if len(match.Sources) != 0 && (containsIP(match.Sources, flow.Source) == match.NegateSources) {
		return false
	}
	if len(match.Destinations) != 0 && (containsIP(match.Destinations, flow.Destination) == match.NegateDestinations) {
		return false
	}
	if len(match.Protocols) != 0 {
		found := false
		for _, protocol := range match.Protocols {
			found = found || protocol == *flow.Protocol
		}
		if found == match.NegateProtocols {
			return false
		}
	}
	if len(match.DestinationPorts) != 0 {
		found := false
		for _, port := range match.DestinationPorts {
			found = found || (port.First <= *flow.DestinationPort && *flow.DestinationPort <= port.Last)
		}
		if found == match.NegateDestinationPorts {
			return false
		}
	}
	return true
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

func selectAction(action domain.Action, availability map[string]bool) domain.Decision {
	if action.Kind == domain.ActionBlock {
		return domain.Decision{Action: domain.ActionBlock, Reason: domain.ReasonBlocked}
	}
	targets := append([]string{action.Egress}, action.Alternatives...)
	decision := domain.Decision{Action: domain.ActionBlock, Reason: domain.ReasonUnavailable}
	for _, target := range targets {
		decision.Tried = append(decision.Tried, target)
		if availability[target] {
			decision.Action, decision.Egress, decision.Reason = domain.ActionRoute, target, domain.ReasonRouted
			break
		}
	}
	return decision
}

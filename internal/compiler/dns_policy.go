package compiler

import (
	"fmt"
	"net/netip"
	"slices"
	"time"

	"switchyard/internal/domain"
)

const maxDNSPolicySets = 512

type UnknownDNSAddressSetError struct {
	RuleID string
	Group  domain.DNSGroupVersion
	Family domain.PathAddressFamily
}

func (e *UnknownDNSAddressSetError) Error() string {
	return fmt.Sprintf("rule %q: DNS address set %q for %s is unknown, incomplete or expired", e.RuleID, e.Group.GroupID, e.Family)
}

// EvaluateDNSPolicy uses observed destination IP membership as an additional
// predicate on ordinary policy rules. A known empty/nonmatching set permits
// the next rule or default. Unknown coverage is distinct from a known miss.
func EvaluateDNSPolicy(policy domain.Policy, conditions []domain.DNSRuleCondition, view domain.DNSPolicyView,
	flow domain.Flow, availability map[string]bool,
) (domain.DNSPolicyDecision, error) {
	var empty domain.DNSPolicyDecision
	if len(conditions) == 0 {
		decision, err := EvaluatePolicy(policy, flow, availability)
		return domain.DNSPolicyDecision{Decision: decision}, err
	}
	if !validAddress(flow.Source) || !validAddress(flow.Destination) || flow.Source.BitLen() != flow.Destination.BitLen() ||
		(flow.DestinationPort != nil && (flow.Protocol == nil || !hasPorts(*flow.Protocol))) {
		return empty, fmt.Errorf("invalid packet context")
	}
	if !validDNSResolver(view.Resolver) || view.At.IsZero() || len(view.Sets) > maxDNSPolicySets {
		return empty, fmt.Errorf("invalid DNS policy view")
	}
	rules, err := orderedPolicyRules(policy)
	if err != nil {
		return empty, err
	}
	byRule, err := dnsConditions(rules, conditions, view.Resolver.Node.TenantID)
	if err != nil {
		return empty, err
	}
	sets, err := dnsPolicySets(view)
	if err != nil {
		return empty, err
	}
	family := domain.PathIPv4
	if flow.Destination.Is6() {
		family = domain.PathIPv6
	}
	for _, rule := range rules {
		matched, ordinaryErr := matches(rule.Match, flow)
		if !matched && ordinaryErr == nil {
			continue
		}
		groups := byRule[rule.ID]
		evidence, missing := dnsMatches(groups, sets, view, flow.Destination, family)
		if len(groups) != 0 && len(evidence) == 0 && missing == nil {
			continue
		}
		if ordinaryErr != nil {
			return empty, fmt.Errorf("rule %q: %w", rule.ID, ordinaryErr)
		}
		if len(evidence) == 0 && missing != nil {
			return empty, &UnknownDNSAddressSetError{RuleID: rule.ID, Group: *missing, Family: family}
		}
		decision, err := selectAction(rule.Action, availability, rule.ID, false)
		return domain.DNSPolicyDecision{Decision: decision, Groups: evidence}, err
	}
	decision, err := selectAction(*policy.Default, availability, "", true)
	return domain.DNSPolicyDecision{Decision: decision}, err
}

func dnsConditions(rules []domain.Rule, conditions []domain.DNSRuleCondition, tenant string) (map[string][]domain.DNSGroupVersion, error) {
	if len(conditions) > len(rules) {
		return nil, fmt.Errorf("too many DNS rule conditions")
	}
	known := make(map[string]bool, len(rules))
	for _, rule := range rules {
		known[rule.ID] = true
	}
	byRule := make(map[string][]domain.DNSGroupVersion, len(conditions))
	for _, condition := range conditions {
		if !known[condition.RuleID] || byRule[condition.RuleID] != nil || len(condition.Groups) == 0 || len(condition.Groups) > maxDNSPolicySets {
			return nil, fmt.Errorf("invalid DNS rule condition for %q", condition.RuleID)
		}
		seen := make(map[domain.DNSGroupVersion]bool, len(condition.Groups))
		for _, group := range condition.Groups {
			if !validDNSGroupVersion(group) || group.TenantID != tenant || seen[group] {
				return nil, fmt.Errorf("invalid DNS group version in rule %q", condition.RuleID)
			}
			seen[group] = true
		}
		byRule[condition.RuleID] = condition.Groups
	}
	return byRule, nil
}

func dnsPolicySets(view domain.DNSPolicyView) (map[domain.DNSAddressSetKey]domain.DNSAddressSet, error) {
	sets := make(map[domain.DNSAddressSetKey]domain.DNSAddressSet, len(view.Sets))
	const maxMembers = MaxDNSSetMembers * 4
	members := 0
	for _, set := range view.Sets {
		if _, exists := sets[set.Key]; exists || set.Key.Resolver != view.Resolver || !validDNSSetHeader(set) ||
			len(set.Members) > maxMembers-members || !validDNSMembers(set) {
			return nil, fmt.Errorf("invalid, duplicate or out-of-scope DNS address set")
		}
		sets[set.Key] = set
		members += len(set.Members)
	}
	return sets, nil
}

func dnsMatches(groups []domain.DNSGroupVersion, sets map[domain.DNSAddressSetKey]domain.DNSAddressSet,
	view domain.DNSPolicyView, address netip.Addr, family domain.PathAddressFamily,
) ([]domain.DNSGroupMatch, *domain.DNSGroupVersion) {
	var matches []domain.DNSGroupMatch
	var missing *domain.DNSGroupVersion
	for _, group := range groups {
		set, found := sets[domain.DNSAddressSetKey{Resolver: view.Resolver, Group: group, Family: family}]
		if !found || view.At.Before(set.ObservedAt) || !view.At.Before(set.FreshUntil) {
			if missing == nil {
				missing = &group
			}
			continue
		}
		if evidence := activeDNSMembers(set, address, view.At); len(evidence) != 0 {
			matches = append(matches, domain.DNSGroupMatch{Group: group, Expiry: set.Expiry, Members: evidence})
		}
	}
	return matches, missing
}

func activeDNSMembers(set domain.DNSAddressSet, address netip.Addr, at time.Time) []domain.DNSAddressMember {
	start, _ := slices.BinarySearchFunc(set.Members, address, func(member domain.DNSAddressMember, target netip.Addr) int {
		return member.Address.Compare(target)
	})
	var evidence []domain.DNSAddressMember
	for _, member := range set.Members[start:] {
		if member.Address != address {
			break
		}
		if member.ExpiresAt.IsZero() || at.Before(member.ExpiresAt) {
			evidence = append(evidence, member)
		}
	}
	return evidence
}

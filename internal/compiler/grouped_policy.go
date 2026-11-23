package compiler

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"switchyard/internal/domain"
)

// chargeAddressWork uses a single limit for policy, tenant library indexing,
// and group visits, including visits repeated through different paths.
func chargeAddressWork(work *int, amount int) error {
	if amount > MaxAddressGroupWork-*work {
		return fmt.Errorf("policy address resolution exceeds maximum work %d", MaxAddressGroupWork)
	}
	*work += amount
	return nil
}

// ResolveGroupedPolicy expands address group references for a single tenant.
// Every field's direct and grouped prefixes are ORed. An error returns no
// partial result. Input slices and pointers must remain unchanged during the
// call; the returned policy and provenance retain no mutable input aliases.
// This function does not validate paths or create an installable plan.
func ResolveGroupedPolicy(input domain.GroupedPolicy, library []domain.AddressGroup) (domain.ResolvedPolicy, error) {
	if strings.TrimSpace(input.TenantID) == "" {
		return domain.ResolvedPolicy{}, fmt.Errorf("tenant ID is required")
	}
	if input.Default == nil {
		return domain.ResolvedPolicy{}, fmt.Errorf("default action is required")
	}
	work := 0
	if err := chargeAddressWork(&work, len(input.Rules)); err != nil {
		return domain.ResolvedPolicy{}, err
	}
	if err := chargeAddressWork(&work, len(input.Default.Alternatives)); err != nil {
		return domain.ResolvedPolicy{}, err
	}
	if err := validateAction(*input.Default); err != nil {
		return domain.ResolvedPolicy{}, fmt.Errorf("default action: %w", err)
	}
	rules := append([]domain.GroupedPolicyRule(nil), input.Rules...)
	ids := make(map[string]bool, len(rules))
	orders := make(map[int64]bool, len(rules))
	for _, grouped := range rules {
		rule := grouped.Rule
		if strings.TrimSpace(rule.ID) == "" || ids[rule.ID] {
			return domain.ResolvedPolicy{}, fmt.Errorf("rule ID %q must be nonempty and unique", rule.ID)
		}
		if orders[rule.Order] {
			return domain.ResolvedPolicy{}, fmt.Errorf("duplicate rule order %d", rule.Order)
		}
		ids[rule.ID], orders[rule.Order] = true, true
		for _, amount := range []int{len(rule.Match.Sources), len(rule.Match.Destinations), len(rule.Match.Protocols), len(rule.Match.DestinationPorts), len(rule.Action.Alternatives), len(grouped.SourceGroups), len(grouped.DestinationGroups)} {
			if err := chargeAddressWork(&work, amount); err != nil {
				return domain.ResolvedPolicy{}, err
			}
		}
		if err := validateAction(rule.Action); err != nil {
			return domain.ResolvedPolicy{}, fmt.Errorf("rule %q: %w", rule.ID, err)
		}
	}
	// Filter once so that unrelated tenants' data is neither charged to this
	// tenant nor repeatedly scanned for each rule field.
	var tenantLibrary []domain.AddressGroup
	for _, group := range library {
		if group.TenantID != input.TenantID {
			continue
		}
		if err := chargeAddressWork(&work, 1); err != nil {
			return domain.ResolvedPolicy{}, err
		}
		tenantLibrary = append(tenantLibrary, group)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].Rule.Order < rules[j].Rule.Order })
	def := cloneAction(*input.Default)
	result := domain.ResolvedPolicy{
		TenantID:       input.TenantID,
		Policy:         domain.Policy{Default: &def, Rules: make([]domain.Rule, 0, len(rules))},
		AddressSources: make([]domain.RuleAddressSources, 0, len(rules)),
	}
	for _, grouped := range rules {
		rule := grouped.Rule
		sources, sourceOrigins, err := resolvePolicyField(input.TenantID, tenantLibrary, rule.Match.Sources, grouped.SourceGroups, &work)
		if err != nil {
			return domain.ResolvedPolicy{}, fmt.Errorf("rule %q sources: %w", rule.ID, err)
		}
		destinations, destinationOrigins, err := resolvePolicyField(input.TenantID, tenantLibrary, rule.Match.Destinations, grouped.DestinationGroups, &work)
		if err != nil {
			return domain.ResolvedPolicy{}, fmt.Errorf("rule %q destinations: %w", rule.ID, err)
		}
		rule.Match.Sources, rule.Match.Destinations = sources, destinations
		rule.Match.Protocols = append([]uint8(nil), rule.Match.Protocols...)
		rule.Match.DestinationPorts = append([]domain.PortRange(nil), rule.Match.DestinationPorts...)
		rule.Action = cloneAction(rule.Action)
		if err := validateMatch(rule.Match); err != nil {
			return domain.ResolvedPolicy{}, fmt.Errorf("rule %q: %w", rule.ID, err)
		}
		result.Policy.Rules = append(result.Policy.Rules, rule)
		result.AddressSources = append(result.AddressSources, domain.RuleAddressSources{
			RuleID: rule.ID, Order: rule.Order, Sources: sourceOrigins, Destinations: destinationOrigins,
		})
	}
	return result, nil
}

func cloneAction(action domain.Action) domain.Action {
	action.Alternatives = append([]string(nil), action.Alternatives...)
	return action
}

func resolvePolicyField(tenant string, library []domain.AddressGroup, direct []netip.Prefix, refs []domain.AddressGroupRef, work *int) ([]netip.Prefix, []domain.PolicyAddressSource, error) {
	entries := make(map[netip.Prefix]domain.PolicyAddressSource, len(direct))
	for _, prefix := range direct {
		if !prefix.IsValid() || !validAddress(prefix.Addr()) {
			return nil, nil, fmt.Errorf("invalid direct prefix")
		}
		original := prefix
		prefix = prefix.Masked()
		entry := entries[prefix]
		entry.Prefix, entry.Direct = prefix, true
		entry.DirectPrefixes = append(entry.DirectPrefixes, original)
		entries[prefix] = entry
	}
	if len(refs) != 0 {
		grouped, err := expandAddressGroups(tenant, library, refs, work)
		if err != nil {
			return nil, nil, err
		}
		if len(grouped) == 0 {
			return nil, nil, fmt.Errorf("address groups resolved to an empty set")
		}
		for _, group := range grouped {
			entry := entries[group.Prefix]
			entry.Prefix, entry.GroupSources = group.Prefix, group.Sources
			entries[group.Prefix] = entry
		}
	}
	keys := make([]netip.Prefix, 0, len(entries))
	for prefix := range entries {
		keys = append(keys, prefix)
	}
	sort.Slice(keys, func(i, j int) bool {
		if cmp := keys[i].Addr().Compare(keys[j].Addr()); cmp != 0 {
			return cmp < 0
		}
		return keys[i].Bits() < keys[j].Bits()
	})
	var origins []domain.PolicyAddressSource
	for _, prefix := range keys {
		entry := entries[prefix]
		sort.Slice(entry.DirectPrefixes, func(i, j int) bool {
			if cmp := entry.DirectPrefixes[i].Addr().Compare(entry.DirectPrefixes[j].Addr()); cmp != 0 {
				return cmp < 0
			}
			return entry.DirectPrefixes[i].Bits() < entry.DirectPrefixes[j].Bits()
		})
		unique := entry.DirectPrefixes[:0]
		for _, original := range entry.DirectPrefixes {
			if len(unique) == 0 || unique[len(unique)-1] != original {
				unique = append(unique, original)
			}
		}
		entry.DirectPrefixes = unique
		origins = append(origins, entry)
	}
	return keys, origins, nil
}

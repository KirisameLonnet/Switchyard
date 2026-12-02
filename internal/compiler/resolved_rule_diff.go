package compiler

import (
	"errors"
	"reflect"
	"slices"
	"sort"

	"switchyard/internal/domain"
)

var ErrInvalidResolvedRuleDiff = errors.New("invalid input for resolved rule diff")

type RuleChangeKind string

const (
	RuleAdded   RuleChangeKind = "added"
	RuleRemoved RuleChangeKind = "removed"
	RuleChanged RuleChangeKind = "changed"
)

// ResolvedRuleView contains one resolved rule and its retained address
// provenance. It is not a complete representation of the original document.
type ResolvedRuleView struct {
	Rule           domain.Rule
	AddressSources domain.RuleAddressSources
	DNSGroups      []domain.DNSGroupVersion
}

type ResolvedRuleChange struct {
	RuleID string
	Kind   RuleChangeKind
	Before *ResolvedRuleView
	After  *ResolvedRuleView
	// Fields uses stable names for structural differences on changed rules.
	Fields []string
}

// ResolvedRuleDiff compares the supported decoded rules of two intent
// snapshots and reports the effect on supported packet predicates.
// It does not cover unreferenced groups, every original field spelling,
// reachability or install safety.
// AnalyzeIntentSnapshot diagnostics are not included or compared: an empty
// rule diff does not imply that the two diagnostic sets are equal.
// Snapshot refs are caller-asserted version/digest bindings, not authority.
type ResolvedRuleDiff struct {
	TenantID                          string
	Baseline, Candidate               domain.SnapshotRef
	BaselineDefault, CandidateDefault domain.Action
	DefaultChanged                    bool
	BaselineOrder, CandidateOrder     []string
	Rules                             []ResolvedRuleChange
	Impact                            PolicyImpact
	DNSDependent                      bool
}

// DiffResolvedIntent validates both exact snapshot byte sequences and tenant
// scopes using AnalyzeIntentSnapshot. Input content must not be mutated while
// it is read. Any failure returns a zero result. The caller must independently
// authenticate and authorize the tenant and snapshot version/digest bindings.
// Impact is limited to the resolved policy and concrete packet values.
// To compare diagnostics, inspect each AnalyzeIntentSnapshot result separately.
func DiffResolvedIntent(expectedTenant string, baseline, candidate domain.Snapshot) (ResolvedRuleDiff, error) {
	before, err := AnalyzeIntentSnapshot(expectedTenant, baseline)
	if err != nil {
		return ResolvedRuleDiff{}, ErrInvalidResolvedRuleDiff
	}
	after, err := AnalyzeIntentSnapshot(expectedTenant, candidate)
	if err != nil {
		if IsDNSPolicyCapabilityRejection(err) {
			return ResolvedRuleDiff{}, err
		}
		return ResolvedRuleDiff{}, ErrInvalidResolvedRuleDiff
	}
	return resolvedRuleDiff(expectedTenant, before, after, false)
}

// DiffInstalledDNSIntent describes structural changes without using
// unresolved domain groups as ordinary packet matches.
func DiffInstalledDNSIntent(expectedTenant string, baseline, candidate domain.Snapshot) (ResolvedRuleDiff, error) {
	before, err := AnalyzePolicyDraftSnapshot(expectedTenant, baseline)
	if err != nil {
		return ResolvedRuleDiff{}, ErrInvalidResolvedRuleDiff
	}
	if _, _, err := openWrtDNSConditions(before, ""); err != nil {
		return ResolvedRuleDiff{}, ErrInvalidResolvedRuleDiff
	}
	after, err := AnalyzePolicyDraftSnapshot(expectedTenant, candidate)
	if err != nil {
		return ResolvedRuleDiff{}, ErrInvalidResolvedRuleDiff
	}
	if !after.OpenWrtDNSWithdrawn {
		if _, _, err := openWrtDNSConditions(after, ""); err != nil {
			return ResolvedRuleDiff{}, ErrInvalidResolvedRuleDiff
		}
	}
	return resolvedRuleDiff(expectedTenant, before, after, true)
}

func resolvedRuleDiff(expectedTenant string, before, after domain.IntentAnalysis, nativeDNS bool) (ResolvedRuleDiff, error) {
	if before.Resolved.Policy.Default == nil || after.Resolved.Policy.Default == nil {
		return ResolvedRuleDiff{}, ErrInvalidResolvedRuleDiff
	}
	beforeViews, beforeOrder, err := ruleViews(before.Resolved)
	if err != nil {
		return ResolvedRuleDiff{}, ErrInvalidResolvedRuleDiff
	}
	afterViews, afterOrder, err := ruleViews(after.Resolved)
	if err != nil {
		return ResolvedRuleDiff{}, ErrInvalidResolvedRuleDiff
	}
	applyDNSRuleViews(beforeViews, before.DNSConditions)
	applyDNSRuleViews(afterViews, after.DNSConditions)
	ids := make([]string, 0, len(beforeViews)+len(afterViews))
	for id := range beforeViews {
		ids = append(ids, id)
	}
	for id := range afterViews {
		if _, ok := beforeViews[id]; !ok {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	impact := PolicyImpact{Status: PolicyImpactIndeterminate}
	if !nativeDNS {
		impact, err = ComparePolicyImpact(before.Resolved.Policy, after.Resolved.Policy)
		if err != nil {
			return ResolvedRuleDiff{}, ErrInvalidResolvedRuleDiff
		}
	}
	result := ResolvedRuleDiff{TenantID: expectedTenant, Baseline: before.Input, Candidate: after.Input, BaselineDefault: *before.Resolved.Policy.Default, CandidateDefault: *after.Resolved.Policy.Default, DefaultChanged: !sameAction(*before.Resolved.Policy.Default, *after.Resolved.Policy.Default), BaselineOrder: beforeOrder, CandidateOrder: afterOrder, Rules: make([]ResolvedRuleChange, 0), Impact: impact, DNSDependent: nativeDNS}
	for _, id := range ids {
		old, had := beforeViews[id]
		next, has := afterViews[id]
		switch {
		case !had:
			result.Rules = append(result.Rules, ResolvedRuleChange{RuleID: id, Kind: RuleAdded, After: &next})
		case !has:
			result.Rules = append(result.Rules, ResolvedRuleChange{RuleID: id, Kind: RuleRemoved, Before: &old})
		default:
			fields := changedRuleFields(old, next)
			if len(fields) != 0 {
				result.Rules = append(result.Rules, ResolvedRuleChange{RuleID: id, Kind: RuleChanged, Before: &old, After: &next, Fields: fields})
			}
		}
	}
	return result, nil
}

func applyDNSRuleViews(views map[string]ResolvedRuleView, conditions []domain.DNSRuleCondition) {
	for _, condition := range conditions {
		row := views[condition.RuleID]
		row.DNSGroups = condition.Groups
		views[condition.RuleID] = row
	}
}

func ruleViews(resolved domain.ResolvedPolicy) (map[string]ResolvedRuleView, []string, error) {
	if len(resolved.Policy.Rules) != len(resolved.AddressSources) {
		return nil, nil, ErrInvalidResolvedRuleDiff
	}
	views := make(map[string]ResolvedRuleView, len(resolved.Policy.Rules))
	order := make([]string, 0, len(resolved.Policy.Rules))
	for i, rule := range resolved.Policy.Rules {
		source := resolved.AddressSources[i]
		if source.RuleID != rule.ID || source.Order != rule.Order {
			return nil, nil, ErrInvalidResolvedRuleDiff
		}
		if _, exists := views[rule.ID]; exists {
			return nil, nil, ErrInvalidResolvedRuleDiff
		}
		views[rule.ID] = ResolvedRuleView{Rule: rule, AddressSources: source}
		order = append(order, rule.ID)
	}
	return views, order, nil
}

func sameAction(a, b domain.Action) bool {
	return a.Kind == b.Kind && a.Egress == b.Egress && slices.Equal(a.Alternatives, b.Alternatives)
}

// These field names and their order are deterministic; set members are kept
// in the normalized order supplied by the existing resolver, not interpreted
// as proof of semantic equivalence.
func changedRuleFields(a, b ResolvedRuleView) []string {
	var fields []string
	add := func(changed bool, name string) {
		if changed {
			fields = append(fields, name)
		}
	}
	add(a.Rule.Order != b.Rule.Order, "order")
	am, bm := a.Rule.Match, b.Rule.Match
	add(!slices.Equal(am.Sources, bm.Sources), "match.sources")
	add(am.NegateSources != bm.NegateSources, "match.negateSources")
	add(!reflect.DeepEqual(a.AddressSources.Sources, b.AddressSources.Sources), "provenance.sources")
	add(!slices.Equal(am.Destinations, bm.Destinations), "match.destinations")
	add(!slices.Equal(a.DNSGroups, b.DNSGroups), "match.destinationDomainGroups")
	add(am.NegateDestinations != bm.NegateDestinations, "match.negateDestinations")
	add(!reflect.DeepEqual(a.AddressSources.Destinations, b.AddressSources.Destinations), "provenance.destinations")
	add(!slices.Equal(am.Protocols, bm.Protocols), "match.protocols")
	add(am.NegateProtocols != bm.NegateProtocols, "match.negateProtocols")
	add(!slices.Equal(am.DestinationPorts, bm.DestinationPorts), "match.destinationPorts")
	add(am.NegateDestinationPorts != bm.NegateDestinationPorts, "match.negateDestinationPorts")
	add(a.Rule.Action.Kind != b.Rule.Action.Kind, "action.kind")
	add(a.Rule.Action.Egress != b.Rule.Action.Egress, "action.egress")
	add(!slices.Equal(a.Rule.Action.Alternatives, b.Rule.Action.Alternatives), "action.alternatives")
	return fields
}

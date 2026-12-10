package compiler

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"

	"switchyard/internal/domain"
)

// MaxIntentDiagnostics bounds output even when a valid-size document repeats
// the same input thousands of times. Exceeding it rejects the analysis rather
// than silently dropping diagnostics.
const MaxIntentDiagnostics = 4096

// MaxIntentMatchWork bounds the total rules and resolved match members used
// to compute equality keys, including repeated members before deduplication.
// It tracks the snapshot prefix budget so a pinned rule-source list can be
// compared as one rule match.
const MaxIntentMatchWork = 4 * MaxIPRuleSourceTotalPrefixes

// analyzeIntentDiagnostics covers only the provable cases below. It consumes
// the original already-validated document for duplicate locations and the
// resolved policy for address-family checks. It does not prove rule coverage,
// path safety or platform support.
func analyzeIntentDiagnostics(doc intentDocument, resolved domain.ResolvedPolicy) ([]domain.IntentDiagnostic, error) {
	original := make(map[string]intentRule, len(doc.Rules))
	for _, rule := range doc.Rules {
		original[rule.ID] = rule
	}
	orders := make(map[string]int64, len(resolved.Policy.Rules))
	var diagnostics []domain.IntentDiagnostic
	unconditionalID := ""
	firstMatch := make(map[string]string, len(resolved.Policy.Rules))
	matchWork := 0
	for _, rule := range resolved.Policy.Rules {
		orders[rule.ID] = rule.Order
		raw, ok := original[rule.ID]
		if !ok {
			return nil, fmt.Errorf("diagnostic rule source is missing")
		}
		if unconditionalID != "" {
			if err := appendIntentDiagnostic(&diagnostics, domain.IntentDiagnostic{
				Code: domain.IntentShadowedByUnconditional, RuleID: rule.ID, RelatedRuleID: unconditionalID, Fields: []string{"match"},
			}); err != nil {
				return nil, err
			}
		}
		key, err := identicalMatchKey(rule.Match, &matchWork)
		if err != nil {
			return nil, err
		}
		if unconditionalID == "" && !unconditionalMatch(rule.Match) {
			if earlier, exists := firstMatch[key]; exists {
				if err := appendIntentDiagnostic(&diagnostics, domain.IntentDiagnostic{
					Code: domain.IntentShadowedByIdenticalMatch, RuleID: rule.ID, RelatedRuleID: earlier, Fields: []string{"match"},
				}); err != nil {
					return nil, err
				}
			} else {
				firstMatch[key] = rule.ID
			}
		}
		if unconditionalID == "" && unconditionalMatch(rule.Match) {
			unconditionalID = rule.ID
		}
		if !rule.Match.NegateSources && !rule.Match.NegateDestinations && len(rule.Match.Sources) != 0 && len(rule.Match.Destinations) != 0 &&
			addressFamilies(rule.Match.Sources)&addressFamilies(rule.Match.Destinations) == 0 {
			fields := make([]string, 0, 4)
			if len(raw.Match.Sources) != 0 {
				fields = append(fields, "match.sources")
			}
			if len(raw.Match.SourceGroups) != 0 {
				fields = append(fields, "match.sourceGroups")
			}
			if len(raw.Match.Destinations) != 0 {
				fields = append(fields, "match.destinations")
			}
			if len(raw.Match.DestinationGroups) != 0 {
				fields = append(fields, "match.destinationGroups")
			}
			if err := appendIntentDiagnostic(&diagnostics, domain.IntentDiagnostic{
				Code: domain.IntentDisjointAddressFamilies, RuleID: rule.ID, Fields: fields,
			}); err != nil {
				return nil, err
			}
		}
		if !rule.Match.NegateProtocols && len(rule.Match.Protocols) != 0 && len(rule.Match.DestinationPorts) != 0 && !containsPortProtocol(rule.Match.Protocols) {
			if err := appendIntentDiagnostic(&diagnostics, domain.IntentDiagnostic{
				Code: domain.IntentIncompatiblePortProtocol, RuleID: rule.ID, Fields: []string{"match.protocols", "match.destinationPorts"},
			}); err != nil {
				return nil, err
			}
		}
		for _, pair := range []struct {
			field  string
			values []string
		}{{"match.sources", raw.Match.Sources}, {"match.destinations", raw.Match.Destinations}} {
			prefixes := make([]netip.Prefix, 0, len(pair.values))
			for _, value := range pair.values {
				prefix, err := parseIntentPrefix(value)
				if err != nil {
					return nil, fmt.Errorf("diagnostic source prefix is invalid: %w", err)
				}
				prefixes = append(prefixes, prefix.Masked())
			}
			if err := appendDuplicateDiagnostics(&diagnostics, rule.ID, pair.field, prefixes); err != nil {
				return nil, err
			}
		}
		if err := appendDuplicateDiagnostics(&diagnostics, rule.ID, "match.sourceGroups", raw.Match.SourceGroups); err != nil {
			return nil, err
		}
		if err := appendDuplicateDiagnostics(&diagnostics, rule.ID, "match.destinationGroups", raw.Match.DestinationGroups); err != nil {
			return nil, err
		}
		if err := appendDuplicateDiagnostics(&diagnostics, rule.ID, "match.protocols", raw.Match.Protocols); err != nil {
			return nil, err
		}
		if err := appendDuplicateDiagnostics(&diagnostics, rule.ID, "match.destinationPorts", raw.Match.DestinationPorts); err != nil {
			return nil, err
		}
	}
	sort.Slice(diagnostics, func(i, j int) bool {
		a, b := diagnostics[i], diagnostics[j]
		if orders[a.RuleID] != orders[b.RuleID] {
			return orders[a.RuleID] < orders[b.RuleID]
		}
		if a.Code != b.Code {
			return a.Code < b.Code
		}
		if a.Fields[0] != b.Fields[0] {
			return a.Fields[0] < b.Fields[0]
		}
		if len(a.Locations) != 0 && len(b.Locations) != 0 {
			if a.Locations[0].Index != b.Locations[0].Index {
				return a.Locations[0].Index < b.Locations[0].Index
			}
			return a.Locations[1].Index < b.Locations[1].Index
		}
		return a.RelatedRuleID < b.RelatedRuleID
	})
	return diagnostics, nil
}

// identicalMatchKey only proves equality of individual normalized field sets,
// not arbitrary overlaps, union containment, or equivalent port intervals.
// A struct is encoded with explicit fields to avoid ambiguous concatenations.
func identicalMatchKey(match domain.Match, work *int) (string, error) {
	for _, n := range []int{1, len(match.Sources), len(match.Destinations), len(match.Protocols), len(match.DestinationPorts)} {
		if n > MaxIntentMatchWork-*work {
			return "", fmt.Errorf("intent match equality exceeds maximum work %d", MaxIntentMatchWork)
		}
		*work += n
	}
	prefixes := func(in []netip.Prefix) []netip.Prefix {
		out := make([]netip.Prefix, len(in))
		for i, p := range in {
			out[i] = p.Masked()
		}
		sort.Slice(out, func(i, j int) bool {
			if c := out[i].Addr().Compare(out[j].Addr()); c != 0 {
				return c < 0
			}
			return out[i].Bits() < out[j].Bits()
		})
		return uniqueSorted(out)
	}
	protocols := append([]uint8{}, match.Protocols...)
	sort.Slice(protocols, func(i, j int) bool { return protocols[i] < protocols[j] })
	ports := append([]domain.PortRange{}, match.DestinationPorts...)
	sort.Slice(ports, func(i, j int) bool {
		if ports[i].First != ports[j].First {
			return ports[i].First < ports[j].First
		}
		return ports[i].Last < ports[j].Last
	})
	normalized := match
	normalized.Sources = prefixes(match.Sources)
	normalized.Destinations = prefixes(match.Destinations)
	normalized.Protocols = uniqueSorted(protocols)
	normalized.DestinationPorts = uniqueSorted(ports)
	encoded, err := json.Marshal(normalized)
	if err != nil {
		return "", fmt.Errorf("encode normalized match: %w", err)
	}
	return string(encoded), nil
}

func uniqueSorted[T comparable](values []T) []T {
	unique := values[:0]
	for _, v := range values {
		if len(unique) == 0 || unique[len(unique)-1] != v {
			unique = append(unique, v)
		}
	}
	return unique
}

func unconditionalMatch(match domain.Match) bool {
	return len(match.Sources) == 0 && len(match.Destinations) == 0 && len(match.Protocols) == 0 && len(match.DestinationPorts) == 0
}

func addressFamilies(prefixes []netip.Prefix) uint8 {
	var families uint8
	for _, prefix := range prefixes {
		if prefix.Addr().Is4() {
			families |= 1
		} else if prefix.Addr().Is6() {
			families |= 2
		}
	}
	return families
}

func containsPortProtocol(protocols []uint8) bool {
	for _, protocol := range protocols {
		if hasPorts(protocol) {
			return true
		}
	}
	return false
}

func appendDuplicateDiagnostics[T comparable](diagnostics *[]domain.IntentDiagnostic, ruleID, field string, values []T) error {
	first := make(map[T]int, len(values))
	for index, value := range values {
		if earlier, exists := first[value]; exists {
			if err := appendIntentDiagnostic(diagnostics, domain.IntentDiagnostic{
				Code: domain.IntentDuplicateMatchValue, RuleID: ruleID, Fields: []string{field},
				Locations: []domain.IntentLocation{{Field: field, Index: earlier}, {Field: field, Index: index}},
			}); err != nil {
				return err
			}
		} else {
			first[value] = index
		}
	}
	return nil
}

func appendIntentDiagnostic(diagnostics *[]domain.IntentDiagnostic, diagnostic domain.IntentDiagnostic) error {
	if len(*diagnostics) >= MaxIntentDiagnostics {
		return fmt.Errorf("intent diagnostics exceed limit %d", MaxIntentDiagnostics)
	}
	*diagnostics = append(*diagnostics, diagnostic)
	return nil
}

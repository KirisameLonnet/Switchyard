package preview

import (
	"errors"
	"slices"
	"unicode/utf8"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// This conservative preflight runs before DTO allocation. Every source string
// is charged at its worst-case JSON escaped length, plus per-object overhead.
// Compiler work limits remain necessary; callers cannot use this as a general
// unbounded collection validator.
func withinBudget(diff compiler.ResolvedRuleDiff, limit int) bool {
	if limit < 8192 {
		return false
	}
	left := limit - 8192
	charge := func(n int) bool {
		if n < 0 || n > left {
			return false
		}
		left -= n
		return true
	}
	count := func(n, each int) bool { return n >= 0 && each > 0 && n <= left/each && charge(n*each) }
	text := func(s string) bool { return utf8.ValidString(s) && len(s) <= left/6 && charge(len(s)*6) }
	action := func(a domain.Action) bool {
		if !charge(128) || !text(string(a.Kind)) || !text(a.Egress) {
			return false
		}
		for _, s := range a.Alternatives {
			if !charge(8) || !text(s) {
				return false
			}
		}
		return true
	}
	if !text(diff.TenantID) || !text(diff.Baseline.Digest) || !text(diff.Candidate.Digest) || !action(diff.BaselineDefault) || !action(diff.CandidateDefault) {
		return false
	}
	for _, witness := range []*compiler.PolicyImpactWitness{diff.Impact.FirstChange, diff.Impact.FirstIndeterminate} {
		if witness == nil {
			continue
		}
		for _, outcome := range []compiler.PolicyImpactOutcome{witness.Baseline, witness.Candidate} {
			if !text(outcome.RuleID) || (outcome.Action != nil && !action(*outcome.Action)) {
				return false
			}
		}
	}
	for _, order := range [][]string{diff.BaselineOrder, diff.CandidateOrder} {
		for _, id := range order {
			if !charge(16) || !text(id) {
				return false
			}
		}
	}
	for _, change := range diff.Rules {
		if !charge(256) || !text(change.RuleID) || !text(string(change.Kind)) {
			return false
		}
		for _, f := range change.Fields {
			if !charge(8) || !text(f) {
				return false
			}
		}
		for _, view := range []*compiler.ResolvedRuleView{change.Before, change.After} {
			if view == nil {
				continue
			}
			m := view.Rule.Match
			if !charge(1024) || !text(view.Rule.ID) || !text(view.AddressSources.RuleID) || !action(view.Rule.Action) || !count(len(m.Sources), 64) || !count(len(m.Destinations), 64) || !count(len(m.Protocols), 16) || !count(len(m.DestinationPorts), 64) {
				return false
			}
			for _, origins := range [][]domain.PolicyAddressSource{view.AddressSources.Sources, view.AddressSources.Destinations} {
				for _, source := range origins {
					if !charge(256) || !count(len(source.DirectPrefixes), 64) {
						return false
					}
					for _, path := range source.GroupSources {
						if !charge(64) || !text(path.TenantID) {
							return false
						}
						for _, step := range path.Path {
							if !charge(64) || !text(step.GroupID) || !text(step.MemberID) {
								return false
							}
						}
					}
				}
			}
		}
	}
	return true
}

var errInvalidResult = errors.New("invalid preview result")

func mapResult(tenant, resource string, result controller.PreviewIntentResult) (*v1.PreviewIntentResponse, error) {
	diff := result.Difference
	baseline, err := mapAction(diff.BaselineDefault)
	if err != nil {
		return nil, err
	}
	candidate, err := mapAction(diff.CandidateDefault)
	if err != nil {
		return nil, err
	}
	if diff.DefaultChanged != !(diff.BaselineDefault.Kind == diff.CandidateDefault.Kind && diff.BaselineDefault.Egress == diff.CandidateDefault.Egress && slices.Equal(diff.BaselineDefault.Alternatives, diff.CandidateDefault.Alternatives)) {
		return nil, errInvalidResult
	}
	before, after := map[string]bool{}, map[string]bool{}
	for _, pair := range []struct {
		ids  []string
		seen map[string]bool
	}{{diff.BaselineOrder, before}, {diff.CandidateOrder, after}} {
		for _, id := range pair.ids {
			if id == "" || pair.seen[id] {
				return nil, errInvalidResult
			}
			pair.seen[id] = true
		}
	}
	impact, err := mapPolicyImpact(diff.Impact, before, after, diff.DNSDependent)
	if err != nil {
		return nil, err
	}
	dto := &v1.PreviewDifference{BaselineDefault: baseline, CandidateDefault: candidate, DefaultChanged: diff.DefaultChanged, BaselineOrder: append([]string(nil), diff.BaselineOrder...), CandidateOrder: append([]string(nil), diff.CandidateOrder...), PolicyImpact: impact}
	changedIDs := map[string]bool{}
	for _, change := range diff.Rules {
		if change.RuleID == "" || changedIDs[change.RuleID] {
			return nil, errInvalidResult
		}
		changedIDs[change.RuleID] = true
		switch change.Kind {
		case compiler.RuleAdded:
			if before[change.RuleID] || !after[change.RuleID] || change.Before != nil || change.After == nil || len(change.Fields) != 0 {
				return nil, errInvalidResult
			}
		case compiler.RuleRemoved:
			if !before[change.RuleID] || after[change.RuleID] || change.Before == nil || change.After != nil || len(change.Fields) != 0 {
				return nil, errInvalidResult
			}
		case compiler.RuleChanged:
			if !before[change.RuleID] || !after[change.RuleID] || change.Before == nil || change.After == nil || len(change.Fields) == 0 {
				return nil, errInvalidResult
			}
		default:
			return nil, errInvalidResult
		}
		old, err := mapRuleView(tenant, change.RuleID, change.Before)
		if err != nil {
			return nil, err
		}
		next, err := mapRuleView(tenant, change.RuleID, change.After)
		if err != nil {
			return nil, err
		}
		fields := map[string]bool{}
		for _, f := range change.Fields {
			if !validChangeField(f) || fields[f] {
				return nil, errInvalidResult
			}
			fields[f] = true
		}
		dto.Rules = append(dto.Rules, &v1.PreviewRuleChange{RuleId: change.RuleID, Kind: string(change.Kind), Before: old, After: next, Fields: append([]string(nil), change.Fields...)})
	}
	return &v1.PreviewIntentResponse{TenantId: tenant, ResourceId: resource, BaselineRevision: result.BaselineRevision, BaselineDigest: result.BaselineDigest, CandidateDigest: result.CandidateDigest, Difference: dto}, nil
}

func mapPolicyImpact(impact compiler.PolicyImpact, before, after map[string]bool, dnsDependent bool) (*v1.PreviewPolicyImpact, error) {
	if impact.Changed > impact.Classes || impact.Indeterminate > impact.Classes-impact.Changed ||
		(impact.Changed > 0) != (impact.FirstChange != nil) || (impact.Indeterminate > 0) != (impact.FirstIndeterminate != nil) {
		return nil, errInvalidResult
	}
	switch impact.Status {
	case compiler.PolicyImpactComplete:
		if impact.Classes == 0 || impact.Indeterminate != 0 {
			return nil, errInvalidResult
		}
	case compiler.PolicyImpactIndeterminate:
		if impact.Indeterminate == 0 && (!dnsDependent || impact.Classes != 0) {
			return nil, errInvalidResult
		}
	case compiler.PolicyImpactLimit:
		if impact.Classes != 0 {
			return nil, errInvalidResult
		}
	default:
		return nil, errInvalidResult
	}
	dto := &v1.PreviewPolicyImpact{Status: impact.Status, Classes: impact.Classes, Changed: impact.Changed, Indeterminate: impact.Indeterminate}
	if sample := impact.FirstChange; sample != nil {
		a, b := sample.Baseline.Action, sample.Candidate.Action
		if a == nil || b == nil || (a.Kind == b.Kind && a.Egress == b.Egress && slices.Equal(a.Alternatives, b.Alternatives)) {
			return nil, errInvalidResult
		}
		witness, err := mapImpactWitness(sample, before, after)
		if err != nil {
			return nil, err
		}
		dto.FirstChange = witness
	}
	if sample := impact.FirstIndeterminate; sample != nil {
		if sample.Baseline.Action != nil && sample.Candidate.Action != nil {
			return nil, errInvalidResult
		}
		witness, err := mapImpactWitness(sample, before, after)
		if err != nil {
			return nil, err
		}
		dto.FirstIndeterminate = witness
	}
	return dto, nil
}

func mapImpactWitness(witness *compiler.PolicyImpactWitness, before, after map[string]bool) (*v1.PreviewImpactWitness, error) {
	flow := witness.Flow
	if !flow.Source.IsValid() || !flow.Destination.IsValid() || flow.Source.Is4In6() || flow.Destination.Is4In6() ||
		flow.Source.Zone() != "" || flow.Destination.Zone() != "" || flow.Source.BitLen() != flow.Destination.BitLen() ||
		flow.Protocol == nil {
		return nil, errInvalidResult
	}
	protocol := uint32(*flow.Protocol)
	dto := &v1.PreviewImpactWitness{Source: flow.Source.String(), Destination: flow.Destination.String(), Protocol: &protocol}
	if flow.DestinationPort != nil {
		if protocol != 6 && protocol != 17 && protocol != 132 {
			return nil, errInvalidResult
		}
		port := uint32(*flow.DestinationPort)
		dto.DestinationPort = &port
	}
	build := func(outcome compiler.PolicyImpactOutcome, rules map[string]bool) (*v1.PreviewImpactOutcome, error) {
		if (outcome.RuleID != "" && !rules[outcome.RuleID]) || (outcome.RuleID == "" && outcome.Action == nil) {
			return nil, errInvalidResult
		}
		result := &v1.PreviewImpactOutcome{RuleId: outcome.RuleID}
		if outcome.Action != nil {
			action, err := mapAction(*outcome.Action)
			if err != nil {
				return nil, err
			}
			result.Action = action
		}
		return result, nil
	}
	baseline, err := build(witness.Baseline, before)
	if err != nil {
		return nil, err
	}
	candidate, err := build(witness.Candidate, after)
	if err != nil {
		return nil, err
	}
	dto.Baseline, dto.Candidate = baseline, candidate
	return dto, nil
}

func validChangeField(f string) bool {
	switch f {
	case "order", "match.sources", "match.negateSources", "provenance.sources", "match.destinations", "match.destinationDomainGroups", "match.negateDestinations", "provenance.destinations", "match.protocols", "match.negateProtocols", "match.destinationPorts", "match.negateDestinationPorts", "action.kind", "action.egress", "action.alternatives":
		return true
	default:
		return false
	}
}

func mapAction(a domain.Action) (*v1.PreviewAction, error) {
	if a.Kind != domain.ActionBlock && a.Kind != domain.ActionRoute {
		return nil, errInvalidResult
	}
	if (a.Kind == domain.ActionBlock && (a.Egress != "" || len(a.Alternatives) != 0)) || (a.Kind == domain.ActionRoute && a.Egress == "") {
		return nil, errInvalidResult
	}
	seen := map[string]bool{a.Egress: true}
	for _, id := range a.Alternatives {
		if id == "" || seen[id] {
			return nil, errInvalidResult
		}
		seen[id] = true
	}
	return &v1.PreviewAction{Kind: string(a.Kind), Egress: a.Egress, Alternatives: append([]string(nil), a.Alternatives...)}, nil
}

func mapRuleView(tenant, id string, view *compiler.ResolvedRuleView) (*v1.PreviewRuleView, error) {
	if view == nil {
		return nil, nil
	}
	if view.Rule.ID != id || view.AddressSources.RuleID != id || view.Rule.Order != view.AddressSources.Order {
		return nil, errInvalidResult
	}
	action, err := mapAction(view.Rule.Action)
	if err != nil {
		return nil, err
	}
	m := view.Rule.Match
	match := &v1.PreviewMatch{NegateSources: m.NegateSources, NegateDestinations: m.NegateDestinations, NegateProtocols: m.NegateProtocols, NegateDestinationPorts: m.NegateDestinationPorts}
	for _, prefix := range m.Sources {
		if !prefix.IsValid() {
			return nil, errInvalidResult
		}
		match.Sources = append(match.Sources, prefix.String())
	}
	for _, prefix := range m.Destinations {
		if !prefix.IsValid() {
			return nil, errInvalidResult
		}
		match.Destinations = append(match.Destinations, prefix.String())
	}
	for _, protocol := range m.Protocols {
		match.Protocols = append(match.Protocols, uint32(protocol))
	}
	for _, port := range m.DestinationPorts {
		if port.First > port.Last {
			return nil, errInvalidResult
		}
		match.DestinationPorts = append(match.DestinationPorts, &v1.PreviewPortRange{First: uint32(port.First), Last: uint32(port.Last)})
	}
	sources, err := mapSources(tenant, view.AddressSources.Sources)
	if err != nil {
		return nil, err
	}
	destinations, err := mapSources(tenant, view.AddressSources.Destinations)
	if err != nil {
		return nil, err
	}
	return &v1.PreviewRuleView{Order: view.Rule.Order, Match: match, Action: action, SourceProvenance: sources, DestinationProvenance: destinations}, nil
}

func mapSources(tenant string, sources []domain.PolicyAddressSource) ([]*v1.PreviewAddressSource, error) {
	result := make([]*v1.PreviewAddressSource, 0, len(sources))
	for _, source := range sources {
		if !source.Prefix.IsValid() || source.Direct != (len(source.DirectPrefixes) != 0) || (!source.Direct && len(source.GroupSources) == 0) {
			return nil, errInvalidResult
		}
		item := &v1.PreviewAddressSource{Prefix: source.Prefix.String(), Direct: source.Direct}
		for _, prefix := range source.DirectPrefixes {
			if !prefix.IsValid() || prefix.Masked() != source.Prefix {
				return nil, errInvalidResult
			}
			item.DirectPrefixes = append(item.DirectPrefixes, prefix.String())
		}
		for _, path := range source.GroupSources {
			if path.TenantID != tenant || len(path.Path) == 0 {
				return nil, errInvalidResult
			}
			p := &v1.PreviewGroupPath{TenantId: path.TenantID}
			for _, step := range path.Path {
				if step.GroupID == "" || step.MemberID == "" {
					return nil, errInvalidResult
				}
				p.Steps = append(p.Steps, &v1.PreviewGroupStep{GroupId: step.GroupID, MemberId: step.MemberID})
			}
			item.GroupPaths = append(item.GroupPaths, p)
		}
		result = append(result, item)
	}
	return result, nil
}

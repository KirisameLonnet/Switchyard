package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"unicode/utf8"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

const maxDiffOutputBytes = 8 << 20

type diffAction struct {
	Kind         domain.ActionKind `json:"kind"`
	Egress       string            `json:"egress,omitempty"`
	Alternatives []string          `json:"alternatives"`
}

type diffPort struct {
	First uint16 `json:"first"`
	Last  uint16 `json:"last"`
}

type diffMatch struct {
	Sources                []string   `json:"sources"`
	NegateSources          bool       `json:"negateSources"`
	Destinations           []string   `json:"destinations"`
	NegateDestinations     bool       `json:"negateDestinations"`
	Protocols              []uint16   `json:"protocols"`
	NegateProtocols        bool       `json:"negateProtocols"`
	DestinationPorts       []diffPort `json:"destinationPorts"`
	NegateDestinationPorts bool       `json:"negateDestinationPorts"`
}

type diffProvenance struct {
	Sources      []addressSource `json:"sources"`
	Destinations []addressSource `json:"destinations"`
}

type diffRuleView struct {
	Order      int64          `json:"order"`
	Match      diffMatch      `json:"match"`
	Action     diffAction     `json:"action"`
	Provenance diffProvenance `json:"provenance"`
}

type diffRule struct {
	RuleID string                  `json:"ruleId"`
	Kind   compiler.RuleChangeKind `json:"kind"`
	Before *diffRuleView           `json:"before,omitempty"`
	After  *diffRuleView           `json:"after,omitempty"`
	Fields []string                `json:"fields"`
}

type diffResult struct {
	Mode             string     `json:"mode"`
	Installable      bool       `json:"installable"`
	Notice           string     `json:"notice"`
	TenantID         string     `json:"tenantId"`
	Baseline         snapshot   `json:"baseline"`
	Candidate        snapshot   `json:"candidate"`
	BaselineDefault  diffAction `json:"baselineDefault"`
	CandidateDefault diffAction `json:"candidateDefault"`
	DefaultChanged   bool       `json:"defaultChanged"`
	BaselineOrder    []string   `json:"baselineOrder"`
	CandidateOrder   []string   `json:"candidateOrder"`
	Rules            []diffRule `json:"rules"`
	PolicyImpact     diffImpact `json:"policyImpact"`
}

type diffImpact struct {
	Status        string `json:"status"`
	Classes       uint32 `json:"classes"`
	Changed       uint32 `json:"changed"`
	Indeterminate uint32 `json:"indeterminate"`
}

func runDiff(args []string, out io.Writer) error {
	usage := errors.New("usage: switchyard diff --tenant TENANT --baseline-version VERSION --baseline-file PATH --candidate-version VERSION --candidate-file PATH")
	flags := flag.NewFlagSet("diff", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var tenant, baseVersion, baseFile, candidateVersion, candidateFile singleArgument
	flags.Var(&tenant, "tenant", "")
	flags.Var(&baseVersion, "baseline-version", "")
	flags.Var(&baseFile, "baseline-file", "")
	flags.Var(&candidateVersion, "candidate-version", "")
	flags.Var(&candidateFile, "candidate-file", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !tenant.set || !baseVersion.set || !baseFile.set || !candidateVersion.set || !candidateFile.set {
		return usage
	}
	baseline, err := loadIntentSnapshot(baseVersion.value, baseFile.value)
	if err != nil {
		return err
	}
	candidate, err := loadIntentSnapshot(candidateVersion.value, candidateFile.value)
	if err != nil {
		return err
	}
	diff, err := compiler.DiffResolvedIntent(tenant.value, baseline, candidate)
	if err != nil {
		return errors.New("invalid intent snapshot or tenant mismatch")
	}
	encoded, err := encodeDiff(diff, maxDiffOutputBytes)
	if err != nil {
		return err
	}
	if n, err := out.Write(encoded); err != nil || n != len(encoded) {
		return errors.New("cannot write diff output")
	}
	return nil
}

func encodeDiff(diff compiler.ResolvedRuleDiff, limit int) ([]byte, error) {
	if !diffWithinBudget(diff, limit) {
		return nil, errors.New("diff output exceeds size limit")
	}
	out := diffResult{
		Mode: "offline-resolved-rule-diff", Installable: false,
		Notice:   "Local comparison of resolved rules and their concrete packet predicates. Path reachability, authorization and installation are determined separately.",
		TenantID: diff.TenantID,
		Baseline: snapshot{Version: diff.Baseline.Version, Digest: diff.Baseline.Digest}, Candidate: snapshot{Version: diff.Candidate.Version, Digest: diff.Candidate.Digest},
		BaselineDefault: makeDiffAction(diff.BaselineDefault), CandidateDefault: makeDiffAction(diff.CandidateDefault), DefaultChanged: diff.DefaultChanged,
		BaselineOrder: append([]string{}, diff.BaselineOrder...), CandidateOrder: append([]string{}, diff.CandidateOrder...), Rules: make([]diffRule, 0, len(diff.Rules)),
		PolicyImpact: diffImpact{Status: diff.Impact.Status, Classes: diff.Impact.Classes, Changed: diff.Impact.Changed, Indeterminate: diff.Impact.Indeterminate},
	}
	for _, change := range diff.Rules {
		out.Rules = append(out.Rules, diffRule{RuleID: change.RuleID, Kind: change.Kind, Before: makeDiffRuleView(change.Before), After: makeDiffRuleView(change.After), Fields: append([]string{}, change.Fields...)})
	}
	data, err := json.Marshal(out)
	if err != nil {
		return nil, errors.New("cannot encode diff output")
	}
	if len(data) >= limit {
		return nil, errors.New("diff output exceeds size limit")
	}
	return append(data, '\n'), nil
}

func makeDiffAction(action domain.Action) diffAction {
	return diffAction{Kind: action.Kind, Egress: action.Egress, Alternatives: append([]string{}, action.Alternatives...)}
}

func makeDiffRuleView(view *compiler.ResolvedRuleView) *diffRuleView {
	if view == nil {
		return nil
	}
	m := view.Rule.Match
	result := &diffRuleView{Order: view.Rule.Order, Action: makeDiffAction(view.Rule.Action), Provenance: diffProvenance{Sources: addressSources(view.AddressSources.Sources), Destinations: addressSources(view.AddressSources.Destinations)}}
	result.Match = diffMatch{Sources: make([]string, 0, len(m.Sources)), NegateSources: m.NegateSources, Destinations: make([]string, 0, len(m.Destinations)), NegateDestinations: m.NegateDestinations, Protocols: make([]uint16, 0, len(m.Protocols)), NegateProtocols: m.NegateProtocols, DestinationPorts: make([]diffPort, 0, len(m.DestinationPorts)), NegateDestinationPorts: m.NegateDestinationPorts}
	for _, prefix := range m.Sources {
		result.Match.Sources = append(result.Match.Sources, prefix.String())
	}
	for _, prefix := range m.Destinations {
		result.Match.Destinations = append(result.Match.Destinations, prefix.String())
	}
	for _, protocol := range m.Protocols {
		result.Match.Protocols = append(result.Match.Protocols, uint16(protocol))
	}
	for _, port := range m.DestinationPorts {
		result.Match.DestinationPorts = append(result.Match.DestinationPorts, diffPort{First: port.First, Last: port.Last})
	}
	return result
}

// diffWithinBudget is a conservative bound before constructing DTOs or
// marshaling. Strings are counted with JSON escaping; fixed per-item allowances
// conservatively cover field names, punctuation and numeric values.
func diffWithinBudget(diff compiler.ResolvedRuleDiff, limit int) bool {
	if limit < 4096 {
		return false
	}
	remaining := limit - 4096
	charge := func(n int) bool {
		if n < 0 || n > remaining {
			return false
		}
		remaining -= n
		return true
	}
	text := func(s string) bool {
		if !charge(2) {
			return false
		} // quotes
		for len(s) != 0 {
			c := s[0]
			if c < utf8.RuneSelf {
				n := 1
				switch c {
				case '"', '\\', '\b', '\t', '\n', '\f', '\r':
					n = 2
				case '<', '>', '&':
					n = 6
				default:
					if c < 0x20 {
						n = 6
					}
				}
				if !charge(n) {
					return false
				}
				s = s[1:]
				continue
			}
			r, size := utf8.DecodeRuneInString(s)
			n := size
			if (r == utf8.RuneError && size == 1) || r == '\u2028' || r == '\u2029' {
				n = 6
			}
			if !charge(n) {
				return false
			}
			s = s[size:]
		}
		return true
	}
	action := func(a domain.Action) bool {
		if !charge(128) || !text(string(a.Kind)) || !text(a.Egress) {
			return false
		}
		for _, alternative := range a.Alternatives {
			if !charge(8) || !text(alternative) {
				return false
			}
		}
		return true
	}
	if !text(diff.TenantID) || !text(diff.Baseline.Version) || !text(diff.Baseline.Digest) || !text(diff.Candidate.Version) || !text(diff.Candidate.Digest) || !action(diff.BaselineDefault) || !action(diff.CandidateDefault) {
		return false
	}
	for _, order := range [][]string{diff.BaselineOrder, diff.CandidateOrder} {
		for _, id := range order {
			if !charge(8) || !text(id) {
				return false
			}
		}
	}
	for _, rule := range diff.Rules {
		if !charge(128) || !text(rule.RuleID) || !text(string(rule.Kind)) {
			return false
		}
		for _, field := range rule.Fields {
			if !charge(8) || !text(field) {
				return false
			}
		}
		for _, view := range []*compiler.ResolvedRuleView{rule.Before, rule.After} {
			if view == nil {
				continue
			}
			m := view.Rule.Match
			if !charge(1024) || !action(view.Rule.Action) || !charge(64*(len(m.Sources)+len(m.Destinations)+len(m.DestinationPorts))+8*len(m.Protocols)) {
				return false
			}
			for _, field := range [][]domain.PolicyAddressSource{view.AddressSources.Sources, view.AddressSources.Destinations} {
				for _, source := range field {
					if !charge(256 + 64*len(source.DirectPrefixes)) {
						return false
					}
					for _, path := range source.GroupSources {
						if !charge(32) {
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

//go:build linux

package openwrt

import (
	"encoding/json"
	"fmt"
	"slices"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func matchesPolicyProgram(p domain.OpenWrtPolicyProgram, forward, classifier fw4ChainDump) bool {
	return verifyPolicyProgram(p, forward, classifier) == nil
}

func verifyPolicyProgram(p domain.OpenWrtPolicyProgram, forward, classifier fw4ChainDump) error {
	if p.RemovalOf != "" {
		if compiler.ValidateOpenWrtPolicy(p) != nil || !emptyFW4PolicyChain(forward, p.Routing.Forwarding.Chain) ||
			!emptyFW4PolicyChain(classifier, p.Routing.Prerouting.Chain) {
			return ErrFW4RoutedReadback
		}
		return nil
	}
	forwardRules, preRules, err := compiler.OpenWrtPolicyTransactions(p)
	if err != nil {
		return err
	}
	chain := "swy_" + p.Lease.LeaseID
	check := func(raw []byte, actual fw4ChainDump, classification bool) error {
		var transaction struct {
			Entries []struct {
				Add *struct {
					Rule struct {
						Expr []map[string]any `json:"expr"`
					} `json:"rule"`
				} `json:"add"`
			} `json:"nftables"`
		}
		if json.Unmarshal(raw, &transaction) != nil {
			return fmt.Errorf("%w: malformed native rule transaction", ErrFW4RoutedReadback)
		}
		name := chain
		if classification {
			name += "_cls"
		}
		bypass := compiler.OpenWrtPolicyScopeRules(p, true)
		drops := compiler.OpenWrtPolicyScopeRules(p, false)
		type routeSlot struct {
			routeIndex int
			mask       uint32
		}
		var routeSlots []routeSlot
		for i, route := range p.Routing.Routes {
			if !classification {
				if group, selected := compiler.SelectorOf(p.Routing, route); selected {
					for _, candidate := range group.Candidates {
						routeSlots = append(routeSlots, routeSlot{routeIndex: i, mask: candidate.Mask})
					}
					continue
				}
			}
			routeSlots = append(routeSlots, routeSlot{routeIndex: i, mask: route.Mask})
		}
		routeCount := len(routeSlots)
		count := len(bypass) + routeCount + 2
		if !classification {
			count += len(drops) + len(compiler.OpenWrtDNSGateGuards(p))
		}
		if len(actual.Entries) != count {
			return fmt.Errorf("%w: %s rule count %d, expected %d", ErrFW4RoutedReadback, name, len(actual.Entries), count)
		}
		if len(transaction.Entries) < routeCount+1 {
			return fmt.Errorf("%w: %s transaction rule count %d, expected at least %d", ErrFW4RoutedReadback, name, len(transaction.Entries), routeCount+1)
		}
		checkScope := func(rule compiler.OpenWrtPolicyScopeRule, kind string, index, position int, verdict string) bool {
			wanted := append(compiler.OpenWrtPolicyScopeExpressions(rule), map[string]any{"counter": nil}, map[string]any{verdict: nil})
			current := actual.Entries[position].Rule
			return current != nil && current.Chain == name && current.Comment == fmt.Sprintf("switchyard:%s:%s:%d", p.Lease.LeaseID, kind, index) && matchFW4Expressions(current.Expr, wanted)
		}
		for i, rule := range bypass {
			if !checkScope(rule, "bypass", i, i+2, "return") {
				return fmt.Errorf("%w: %s bypass rule %d", ErrFW4RoutedReadback, name, i)
			}
		}
		for i, command := range transaction.Entries[1 : routeCount+1] {
			if command.Add == nil {
				return fmt.Errorf("%w: %s route command %d", ErrFW4RoutedReadback, name, i)
			}
			slot := routeSlots[i]
			expected := command.Add.Rule.Expr
			kind, index, name := "route", slot.routeIndex, chain
			if classification {
				kind, name = "class", chain+"_cls"
				route := p.Routing.Routes[slot.routeIndex]
				if _, selected := compiler.SelectorOf(p.Routing, route); selected {
					// A policy group is entered with one goto. The group chain
					// owns the mark and every installed candidate chain.
					verdict := expected[len(expected)-1]
					wanted := append(slices.Clone(expected[:len(expected)-1]), map[string]any{"counter": nil}, verdict)
					actualRule := actual.Entries[i+2+len(bypass)].Rule
					if actualRule == nil || actualRule.Chain != name ||
						actualRule.Comment != fmt.Sprintf("switchyard:%s:class:%d", p.Lease.LeaseID, slot.routeIndex) ||
						!matchFW4Expressions(actualRule.Expr, wanted) {
						return fmt.Errorf("%w: %s selector class rule %d", ErrFW4RoutedReadback, name, slot.routeIndex)
					}
					continue
				}
				mark := fw4Meta("mark")
				var retained any = mark
				if route.Mark != route.Mask {
					retained = map[string]any{"&": []any{mark, float64(^route.Mask | route.Mark)}}
				}
				var assigned any = map[string]any{"|": []any{retained, float64(route.Mark)}}
				if ^route.Mask == 0 {
					assigned = float64(route.Mark)
				}
				for _, expression := range expected {
					if mangle, ok := expression["mangle"].(map[string]any); ok {
						mangle["value"] = assigned
					}
				}
			}
			if !classification && slot.mask == ^uint32(0) {
				for _, expression := range expected {
					if match, ok := expression["match"].(map[string]any); ok {
						if left, ok := match["left"].(map[string]any); ok && left["&"] != nil {
							match["left"] = fw4Meta("mark")
						}
					}
				}
			}
			verdict := expected[len(expected)-1]
			expected = append(expected[:len(expected)-1], map[string]any{"counter": nil}, verdict)
			actualRule := actual.Entries[i+2+len(bypass)].Rule
			if actualRule == nil || actualRule.Chain != name || actualRule.Comment != fmt.Sprintf("switchyard:%s:%s:%d", p.Lease.LeaseID, kind, index) || !matchFW4Expressions(actualRule.Expr, expected) {
				return fmt.Errorf("%w: %s route rule %d", ErrFW4RoutedReadback, name, i)
			}
		}
		if !classification {
			for i, rule := range drops {
				if !checkScope(rule, "unmatched", i, 2+len(bypass)+routeCount+i, "drop") {
					return fmt.Errorf("%w: %s unmatched rule %d", ErrFW4RoutedReadback, name, i)
				}
			}
			for i, key := range compiler.OpenWrtDNSGateGuards(p) {
				rule := actual.Entries[2+len(bypass)+routeCount+len(drops)+i].Rule
				if rule == nil || rule.Chain != name || rule.Comment != fmt.Sprintf("switchyard:%s:dns-guard:%d", p.Lease.LeaseID, i) || !matchFW4Expressions(rule.Expr, compiler.OpenWrtDNSGateGuardExpressions(key)) {
					return fmt.Errorf("%w: aggregate DNS destination guard %d", ErrFW4RoutedReadback, i)
				}
			}
		}
		return nil
	}
	if err := check(forwardRules, forward, false); err != nil {
		return err
	}
	return check(preRules, classifier, true)
}

func emptyFW4PolicyChain(dump fw4ChainDump, name string) bool {
	if len(dump.Entries) != 2 || dump.Entries[0].Chain != nil || dump.Entries[0].Rule != nil || dump.Entries[1].Rule != nil {
		return false
	}
	chain := dump.Entries[1].Chain
	return chain != nil && chain.Table == "fw4" && chain.Name == name && chain.Family == "inet" && chain.Hook == "" && chain.Priority == nil
}

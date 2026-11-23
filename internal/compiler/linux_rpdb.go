package compiler

import (
	"fmt"
	"sort"

	"switchyard/internal/domain"
)

const MaxLinuxRPDBRules = 4096

// DiagnoseLinuxRPDB inspects a bounded, caller-authenticated snapshot for a
// same-mark dedicated-table lookup followed by an unreachable/prohibit rule.
// It conservatively rejects any earlier/intervening rule whose mark selector
// might intersect, as well as unsupported selectors, actions, goto and
// suppress. It does not inspect FIB route entries or prove packets are marked,
// classify actual traffic, reserve resources, or authorize installation.
// Snapshot flags are assertions: the caller must bind evidence to actual bytes,
// independently establish authenticity and completeness, and check drift before
// any later execution. No underlying slices may be modified during this call.
func DiagnoseLinuxRPDB(in domain.LinuxRPDBInput) (domain.LinuxRPDBResult, error) {
	if !validLinuxID(in.TenantID) || !validLinuxScope(in.Scope) || (in.Family != domain.LinuxIPv4 && in.Family != domain.LinuxIPv6) || in.MarkMask == 0 || in.MarkValue == 0 || in.MarkValue & ^in.MarkMask != 0 || in.Table == 0 || in.Table == 253 || in.Table == 254 || in.Table == 255 || in.LookupPriority == 0 || in.LookupPriority >= in.TerminalPriority || !validLinuxID(in.MarkLeaseID) || !validLinuxID(in.TableLeaseID) || !validLinuxID(in.LookupLeaseID) || !validLinuxID(in.TerminalLeaseID) {
		return domain.LinuxRPDBResult{}, fmt.Errorf("invalid RPDB diagnostic input")
	}
	if len(in.Rules) > MaxLinuxRPDBRules || len(in.Leases) > MaxLinuxResourceEntries || len(in.Observed) > MaxLinuxResourceEntries {
		return domain.LinuxRPDBResult{}, fmt.Errorf("RPDB snapshot exceeds work limits")
	}
	diagnostics := map[string]bool{}
	unknown, conflict := false, false
	if !in.Consistent || !validLinuxEvidence(in.RuleEvidence, in.Scope) || !in.RuleEvidence.Fresh {
		unknown = true
		diagnostics["rpdb-evidence-unknown"] = true
	}
	claims := []domain.LinuxResourceClaim{
		{TenantID: in.TenantID, Scope: in.Scope, LeaseID: in.MarkLeaseID, Value: domain.LinuxResourceValue{Kind: domain.LinuxMarkMask, Family: domain.LinuxAllFamilies, Mask: in.MarkMask}},
		{TenantID: in.TenantID, Scope: in.Scope, LeaseID: in.TableLeaseID, Value: domain.LinuxResourceValue{Kind: domain.LinuxRouteTable, Family: in.Family, Number: in.Table}},
		{TenantID: in.TenantID, Scope: in.Scope, LeaseID: in.LookupLeaseID, Value: domain.LinuxResourceValue{Kind: domain.LinuxRulePriority, Family: in.Family, Number: in.LookupPriority}},
		{TenantID: in.TenantID, Scope: in.Scope, LeaseID: in.TerminalLeaseID, Value: domain.LinuxResourceValue{Kind: domain.LinuxRulePriority, Family: in.Family, Number: in.TerminalPriority}},
	}
	for _, claim := range claims {
		result, err := PreflightLinuxResource(domain.LinuxResourcePreflightInput{Claim: claim, LeaseEvidence: in.LeaseEvidence, ObservationEvidence: in.ObservationEvidence, Consistent: in.Consistent, Leases: in.Leases, Observed: in.Observed})
		if err != nil {
			return domain.LinuxRPDBResult{}, fmt.Errorf("invalid resource evidence")
		}
		switch result.Status {
		case domain.LinuxResourceConflict:
			conflict = true
			diagnostics["resource-ownership-conflict"] = true
		case domain.LinuxResourceUnknown:
			unknown = true
			diagnostics["resource-ownership-unknown"] = true
		case domain.LinuxResourceNoObservedConflict:
		default:
			unknown = true
			diagnostics["resource-ownership-unknown"] = true
		}
	}
	seen := make(map[uint32]bool, len(in.Rules))
	duplicates := make(map[uint32]bool)
	var lookup, terminal *domain.LinuxRPDBRule
	for i := range in.Rules {
		rule := &in.Rules[i]
		if seen[rule.Priority] {
			duplicates[rule.Priority] = true
			unknown = true
			diagnostics["duplicate-rule-priority"] = true
		}
		seen[rule.Priority] = true
		validSelector := rule.Selector == domain.LinuxRPDBAny && rule.MarkValue == 0 && rule.MarkMask == 0 || rule.Selector == domain.LinuxRPDBMark && rule.MarkMask != 0 && rule.MarkValue & ^rule.MarkMask == 0
		validAction := rule.Action == domain.LinuxRPDBLookup && rule.Table != 0 || (rule.Action == domain.LinuxRPDBUnreachable || rule.Action == domain.LinuxRPDBProhibit) && rule.Table == 0
		if rule.Unsupported || !validSelector || !validAction {
			unknown = true
			diagnostics["unsupported-rule-semantics"] = true
			continue
		}
		if rule.Priority == in.LookupPriority {
			lookup = rule
			continue
		}
		if rule.Priority == in.TerminalPriority {
			terminal = rule
			continue
		}
		if rule.Priority < in.TerminalPriority && rpdbSelectorsOverlap(in.MarkValue, in.MarkMask, rule) {
			unknown = true
			diagnostics["earlier-rule-may-interfere"] = true
		}
	}
	// A priority with multiple rules has no unambiguous candidate, regardless
	// of which one happened to occur last in the supplied snapshot.
	if duplicates[in.LookupPriority] {
		lookup = nil
	}
	if duplicates[in.TerminalPriority] {
		terminal = nil
	}
	if lookup == nil || lookup.Selector != domain.LinuxRPDBMark || lookup.MarkValue != in.MarkValue || lookup.MarkMask != in.MarkMask || lookup.Action != domain.LinuxRPDBLookup || lookup.Table != in.Table {
		unknown = true
		diagnostics["lookup-rule-missing-or-mismatched"] = true
	} else if !rpdbOwnedObserved(in, *lookup, in.LookupLeaseID) {
		unknown = true
		diagnostics["lookup-owner-unknown"] = true
	}
	if terminal == nil || terminal.Selector != domain.LinuxRPDBMark || terminal.MarkValue != in.MarkValue || terminal.MarkMask != in.MarkMask || (terminal.Action != domain.LinuxRPDBUnreachable && terminal.Action != domain.LinuxRPDBProhibit) {
		unknown = true
		diagnostics["terminal-rule-missing-or-mismatched"] = true
	} else if !rpdbOwnedObserved(in, *terminal, in.TerminalLeaseID) {
		unknown = true
		diagnostics["terminal-owner-unknown"] = true
	}
	result := domain.LinuxRPDBResult{Status: domain.LinuxRPDBPatternObserved}
	if conflict {
		result.Status = domain.LinuxRPDBConflict
	} else if unknown {
		result.Status = domain.LinuxRPDBUnknown
	}
	for diagnostic := range diagnostics {
		result.Diagnostics = append(result.Diagnostics, diagnostic)
	}
	sort.Strings(result.Diagnostics)
	return result, nil
}

// Mark selectors intersect if no bit constrained by both requires opposite
// values. Unconstrained mark bits must never be assumed zero.
func rpdbSelectorsOverlap(value, mask uint32, rule *domain.LinuxRPDBRule) bool {
	return (value^rule.MarkValue)&mask&rule.MarkMask == 0
}

func rpdbOwnedObserved(in domain.LinuxRPDBInput, rule domain.LinuxRPDBRule, leaseID string) bool {
	if !validLinuxID(rule.SourceID) || rule.Owner != domain.LinuxOwnerLease || rule.TenantID != in.TenantID || rule.LeaseID != leaseID {
		return false
	}
	want := domain.LinuxResourceValue{Kind: domain.LinuxRulePriority, Family: in.Family, Number: rule.Priority}
	for _, observation := range in.Observed {
		if observation.SourceID == rule.SourceID && observation.Scope == in.Scope && observation.Value == want && observation.Owner == domain.LinuxOwnerLease && observation.TenantID == in.TenantID && observation.LeaseID == leaseID {
			return true
		}
	}
	return false
}

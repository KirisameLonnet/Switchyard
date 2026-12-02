package compiler

import (
	"encoding/hex"
	"encoding/json"
	"net/netip"

	"switchyard/internal/domain"
)

const maxOPNsenseDNSRules = 16

// OPNsenseDNSAliasIdentity binds the native table to the exact resolver and
// group versions. Resolver fragments and PF rules share this identity.
func OPNsenseDNSAliasIdentity(scope domain.DNSResolverScope, group domain.DNSGroupVersion) (name, digest string) {
	key := struct {
		Scope domain.DNSResolverScope
		Group domain.DNSGroupVersion
	}{scope, group}
	raw, _ := json.Marshal(key)
	digest = policyDigest(append([]byte("switchyard.dnsmasq-pf.alias.v1\x00"), raw...))
	return "sy_dns_" + digest[:24], digest
}

// CompileOPNsenseDNSPolicyProgram compiles the packet predicates for a native
// resolver candidate. The caller still needs to validate and activate the
// resolver through the native preparation and release lifecycle.
func CompileOPNsenseDNSPolicyProgram(analysis domain.IntentAnalysis, model domain.OPNsensePolicyModel,
	resolver domain.DNSResolverScope, ingressDevice string,
) (domain.OPNsensePolicyProgram, error) {
	var empty domain.OPNsensePolicyProgram
	policy := analysis.Resolved.Policy
	rules, err := orderedPolicyRules(policy)
	if err != nil || len(rules) == 0 || len(rules) > maxOPNsenseDNSRules || len(analysis.DNSConditions) != len(rules) ||
		policy.Default.Kind != domain.ActionBlock || !validDNSResolver(resolver) || resolver.Node.TenantID != model.TenantID ||
		resolver.Node.NodeID != model.NodeID || resolver.Node.NamespaceID != model.NamespaceID || analysis.Resolved.TenantID != model.TenantID {
		return empty, ErrInvalidPlan
	}
	seenSources := make(map[netip.Prefix]bool, len(model.Sources))
	for _, source := range model.Sources {
		if source.Device != ingressDevice || seenSources[source.Source] {
			return empty, ErrInvalidPlan
		}
		seenSources[source.Source] = true
	}
	aliases := make(map[string]string, len(rules))
	for _, condition := range analysis.DNSConditions {
		if len(condition.Groups) != 1 || !validDNSGroupVersion(condition.Groups[0]) || condition.Groups[0].TenantID != model.TenantID ||
			aliases[condition.RuleID] != "" {
			return empty, ErrInvalidPlan
		}
		aliases[condition.RuleID], _ = OPNsenseDNSAliasIdentity(resolver, condition.Groups[0])
	}
	fallback, err := CompileOPNsensePolicyProgram(model.TenantID, domain.Policy{Default: policy.Default}, model)
	if err != nil {
		return empty, err
	}
	result := fallback
	result.Rules = nil
	for _, rule := range rules {
		alias := aliases[rule.ID]
		if alias == "" || rule.Action.Kind != domain.ActionRoute || len(rule.Action.Alternatives) != 0 {
			return empty, ErrInvalidPlan
		}
		// Partition each rule separately. The native membership test, rather
		// than the static partitioner, determines which ordered rule wins.
		single, err := CompileOPNsensePolicyProgram(model.TenantID, domain.Policy{Rules: []domain.Rule{rule}, Default: policy.Default}, model)
		if err != nil {
			return empty, err
		}
		for _, native := range single.Rules {
			if native.RuleID == rule.ID {
				native.DNSAlias = alias
				result.Rules = append(result.Rules, native)
			}
		}
		if 2*len(result.Rules)+len(fallback.Rules) > MaxOPNsensePolicyRules {
			return empty, ErrPolicyClassLimit
		}
	}
	if len(result.Rules) == 0 {
		return empty, ErrInvalidPlan
	}
	result.Rules = append(result.Rules, fallback.Rules...)
	return result, nil
}

func validOPNsenseDNSAlias(alias string) bool {
	const prefix = "sy_dns_"
	if len(alias) != len(prefix)+24 || alias[:len(prefix)] != prefix {
		return false
	}
	_, err := hex.DecodeString(alias[len(prefix):])
	return err == nil
}

type opnsensePolicyPhysicalRow struct {
	rule   domain.OPNsensePolicyRule
	tag    string
	tagged string
}

func opnsensePolicyPhysicalRows(program domain.OPNsensePolicyProgram) []opnsensePolicyPhysicalRow {
	rows := make([]opnsensePolicyPhysicalRow, 0, len(program.Rules))
	for _, rule := range program.Rules {
		row := opnsensePolicyPhysicalRow{rule: rule}
		if rule.DNSAlias != "" {
			digest := policyDigest([]byte("switchyard/pf-policy/dns-guard/v1\x00" + rule.UUID + "\x00" + rule.DNSAlias))
			guard := rule
			guard.UUID = digest[:8] + "-" + digest[8:12] + "-5" + digest[13:16] + "-a" + digest[17:20] + "-" + digest[20:32]
			guard.Action, guard.Gateway, guard.EgressID, guard.DNSAlias = domain.ActionBlock, nil, "", ""
			// PF updates the packet's evaluation tag even on a non-quick
			// block. The quick route then needs that exact static match and
			// current alias membership. The scoped quick block ends misses.
			row.tagged = "sy_dnsg_" + digest[:24]
			rows = append(rows, opnsensePolicyPhysicalRow{rule: guard, tag: row.tagged})
		}
		rows = append(rows, row)
	}
	return rows
}

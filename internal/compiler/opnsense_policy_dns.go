package compiler

import (
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"

	"switchyard/internal/domain"
)

const maxOPNsenseDNSRules = 16
const OPNsenseDNSAliasExpiryUnsupported = "opnsense-dns-alias-expiry-unsupported"
const minOPNsenseDNSAliasIdleSeconds = 3600

// New DNS policies must use the native expiry schedule supported by OPNsense.
// Historical plans keep their original resolver declaration and verification.
func checkOPNsenseDNSAliasExpiry(model domain.OPNsensePolicyModel) error {
	if model.DNSResolver != nil && model.DNSResolver.IdleTimeoutSeconds < minOPNsenseDNSAliasIdleSeconds {
		return CompileDiagnostic{Code: OPNsenseDNSAliasExpiryUnsupported, Field: "capabilities.opnsenseDns.idleTimeoutSeconds",
			NodeID: model.NodeID, Details: "OPNsense DNS alias expiry must be at least 3600 seconds"}
	}
	return nil
}

func OPNsenseDNSPolicyDisplayName(inputs domain.CompilationInputs) string {
	var c OPNsensePolicyCapabilities
	if !decodeCanonicalArtifact(inputs.Capabilities.Content, &c) || c.SchemaVersion != OPNsensePolicyCapabilitiesSchema ||
		!ValidOPNsensePolicyPreparation(c.Preparation) || !ValidOPNsenseDNSResolver(c.Preparation.Program.Model) {
		return ""
	}
	return "OPNsense 域名分流"
}

func ValidOPNsenseDNSResolver(model domain.OPNsensePolicyModel) bool {
	return validOPNsenseResolverDeclaration(model) &&
		slices.ContainsFunc(model.Sources, func(s domain.OPNsensePolicySource) bool { return s.Device == model.DNSResolver.IngressDevice })
}

func validOPNsenseResolverDeclaration(model domain.OPNsensePolicyModel) bool {
	p := model.DNSResolver
	return p != nil && model.RemovalOf == "" && validDNSResolver(p.Scope) &&
		p.Scope.Node == (domain.NodeRecoveryScope{TenantID: model.TenantID, NodeID: model.NodeID, NamespaceID: model.NamespaceID}) &&
		validLinuxInterface(p.IngressDevice) && p.IngressDevice != "lo0" && p.IdleTimeoutSeconds >= 60 && p.IdleTimeoutSeconds <= 86400
}

func validOPNsenseDNSPolicy(model domain.OPNsensePolicyModel, dns *domain.OPNsenseDNSPolicy) bool {
	if !ValidOPNsenseDNSResolver(model) || len(dns.Groups) == 0 || len(dns.Groups) > domain.DNSRuntimeGroupLimit ||
		len(dns.Conditions) == 0 || len(dns.Conditions) > maxOPNsenseDNSRules ||
		!dns.ScopedMesh && slices.ContainsFunc(model.Sources, func(s domain.OPNsensePolicySource) bool {
			return s.Device != model.DNSResolver.IngressDevice
		}) {
		return false
	}
	groups := make(map[domain.DNSGroupVersion]bool, len(dns.Groups))
	for _, g := range dns.Groups {
		m, err := NewDNSDomainMatcher(g)
		if err != nil || g.Version.TenantID != model.TenantID || !reflect.DeepEqual(m.Group(), g) || groups[g.Version] {
			return false
		}
		groups[g.Version] = true
	}
	seenIDs := make(map[string]bool, len(dns.Conditions))
	usedGroups := make(map[domain.DNSGroupVersion]bool, len(groups))
	for _, condition := range dns.Conditions {
		if !validPlanID(condition.RuleID) || seenIDs[condition.RuleID] || len(condition.Groups) != 1 || !groups[condition.Groups[0]] {
			return false
		}
		seenIDs[condition.RuleID] = true
		usedGroups[condition.Groups[0]] = true
	}
	return len(usedGroups) == len(groups)
}

// CompileOPNsenseDNSReleaseProgram binds the exact authorized group records
// and their predicates to the program used in native preparation and release.
func CompileOPNsenseDNSReleaseProgram(analysis domain.IntentAnalysis, model domain.OPNsensePolicyModel, groups []domain.DNSDomainGroup) (domain.OPNsensePolicyProgram, error) {
	dns := &domain.OPNsenseDNSPolicy{Groups: groups, Conditions: analysis.DNSConditions}
	if !validOPNsenseDNSPolicy(model, dns) {
		return domain.OPNsensePolicyProgram{}, ErrInvalidPlan
	}
	resolver := model.DNSResolver
	p, err := CompileOPNsenseDNSPolicyProgram(analysis, model, resolver.Scope, resolver.IngressDevice)
	if err != nil {
		return p, err
	}
	p.DNS = dns
	return p, nil
}

func validOPNsenseDNSChange(p domain.OPNsensePolicyPreparation) bool {
	m := p.Program.Model
	dns := p.DNS
	target := p.Program.DNS
	priorModel := m
	prior := p.WithdrawFrom
	if p.Removal != nil {
		prior = &p.Removal.Predecessor
	}
	if prior != nil {
		priorModel = prior.Model
		if !reflect.DeepEqual(priorModel.DNSResolver, m.DNSResolver) || prior.DNS != nil && dns == nil ||
			dns != nil && !reflect.DeepEqual(prior.DNS, dns.Previous) {
			return false
		}
	}
	if dns == nil {
		return target == nil && !slices.ContainsFunc(p.Program.Rules, func(r domain.OPNsensePolicyRule) bool { return r.DNSAlias != "" })
	}
	if dns.Previous == nil && target == nil ||
		!validPathDigest(dns.Native.BaselineSHA256) || !validPathDigest(dns.Native.ExternalSHA256) ||
		!validOPNsenseDNSBaseline(priorModel, dns.Previous, dns.Native.CurrentIncludeSHA256) ||
		!validOPNsenseDNSBaseline(m, target, dns.Native.CandidateIncludeSHA256) {
		return false
	}
	byRule := make(map[string]string)
	aliases := make(map[string]bool)
	if target != nil {
		for _, c := range target.Conditions {
			byRule[c.RuleID], _ = OPNsenseDNSAliasIdentity(m.DNSResolver.Scope, c.Groups[0])
			aliases[byRule[c.RuleID]] = true
		}
	}
	if dns.Previous != nil {
		for _, g := range dns.Previous.Groups {
			alias, _ := OPNsenseDNSAliasIdentity(m.DNSResolver.Scope, g.Version)
			delete(aliases, alias)
		}
	}
	for i, alias := range dns.Provision {
		if !aliases[alias] || i > 0 && alias <= dns.Provision[i-1] {
			return false
		}
	}
	found := false
	for _, r := range p.Program.Rules {
		wantAlias := byRule[r.RuleID]
		if target != nil && target.ScopedMesh && r.Device != m.DNSResolver.IngressDevice {
			wantAlias = ""
		}
		if r.DNSAlias != wantAlias || target != nil && !target.ScopedMesh && r.DNSAlias == "" && (r.RuleID != "" || r.Action != domain.ActionBlock) {
			return false
		}
		found = found || r.DNSAlias != ""
	}
	return found == (target != nil)
}

func validOPNsensePreparedDNSResolver(p domain.OPNsensePolicyPreparation) bool {
	model := p.Program.Model
	// An enrolled resolver may be carried forward before any of its sources
	// join the release. The declaration alone cannot authorize DNS rules.
	if model.DNSResolver == nil || ValidOPNsenseDNSResolver(model) ||
		p.Program.DNS == nil && validOPNsenseResolverDeclaration(model) {
		return true
	}
	prior := p.WithdrawFrom
	if p.Removal != nil {
		prior = &p.Removal.Predecessor
	}
	return p.Program.DNS == nil && prior != nil && ValidOPNsenseDNSResolver(prior.Model) &&
		reflect.DeepEqual(prior.Model.DNSResolver, model.DNSResolver)
}

func validOPNsenseDNSBaseline(m domain.OPNsensePolicyModel, profile *domain.OPNsenseDNSPolicy, digest string) bool {
	if profile == nil {
		return digest == ""
	}
	return validPathDigest(digest) && validOPNsenseDNSPolicy(m, profile)
}

func OPNsenseDNSPreparationReferences(inputs domain.CompilationInputs, candidate []byte) ([]domain.DNSGroupVersion, error) {
	var baseline OPNsensePolicyCapabilities
	if !decodeCanonicalArtifact(inputs.Capabilities.Content, &baseline) ||
		baseline.SchemaVersion != OPNsensePolicyCapabilitiesSchema || !ValidOPNsenseDNSResolver(baseline.Preparation.Program.Model) {
		return nil, nil
	}
	analysis, err := preparationDraftAnalysis(inputs, candidate, 0)
	if err != nil {
		return nil, err
	}
	if len(analysis.DNSConditions) == 0 {
		return nil, nil
	}
	model := baseline.Preparation.Program.Model
	if err := checkOPNsenseDNSAliasExpiry(model); err != nil {
		return nil, err
	}
	if _, err := CompileOPNsenseDNSPolicyProgram(analysis, model, model.DNSResolver.Scope, model.DNSResolver.IngressDevice); err != nil {
		return nil, opnsenseDNSProfileError(model.NodeID)
	}
	var refs []domain.DNSGroupVersion
	for _, condition := range analysis.DNSConditions {
		ref := condition.Groups[0]
		if !slices.Contains(refs, ref) {
			refs = append(refs, ref)
		}
	}
	if len(refs) > domain.DNSRuntimeGroupLimit {
		return nil, opnsenseDNSProfileError(model.NodeID)
	}
	return refs, nil
}

func OPNsenseDNSPreparationProgram(job domain.PolicyPreparationJob, baseline OPNsensePolicyCapabilities) (domain.OPNsensePolicyProgram, error) {
	model := baseline.Preparation.Program.Model
	analysis, err := preparationDraftAnalysis(job.Baseline, job.Candidate, job.BaseRevision)
	if err != nil {
		return domain.OPNsensePolicyProgram{}, err
	}
	if len(analysis.DNSConditions) == 0 && len(job.OPNsenseDNSGroups) == 0 {
		return CompileOPNsensePolicyProgram(model.TenantID, analysis.Resolved.Policy, model)
	}
	program, err := CompileOPNsenseDNSReleaseProgram(analysis, model, job.OPNsenseDNSGroups)
	if err != nil {
		return program, opnsenseDNSProfileError(model.NodeID)
	}
	return program, nil
}

func opnsenseDNSProfileError(node string) error {
	return CompileDiagnostic{Code: "unsupported-capability", Field: dnsPolicyTargetField, NodeID: node,
		Details: "the verified OPNsense resolver requires one domain group and verified egress per ordered rule, with a block default"}
}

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
	return compileOPNsenseDNSPolicyProgram(analysis, model, resolver, ingressDevice, false)
}

func compileOPNsenseDNSPolicyProgram(analysis domain.IntentAnalysis, model domain.OPNsensePolicyModel,
	resolver domain.DNSResolverScope, ingressDevice string, scopedMesh bool,
) (domain.OPNsensePolicyProgram, error) {
	var empty domain.OPNsensePolicyProgram
	policy := analysis.Resolved.Policy
	rules, err := orderedPolicyRules(policy)
	if err != nil || len(rules) == 0 || len(rules) > maxOPNsenseDNSRules || !scopedMesh && len(analysis.DNSConditions) != len(rules) ||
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
		if alias == "" && !scopedMesh || alias != "" && rule.Action.Kind != domain.ActionRoute ||
			len(rule.Action.Alternatives)+1 > maxLinuxSelectorCandidates {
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
				// A domain rule with ordered candidates is preinstalled per
				// candidate; the selected one is the only enabled row. DNS
				// gating is unchanged: the alias membership predicate stays on
				// the rule, so an address enters the effective set before the
				// route can carry it.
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
	rule     domain.OPNsensePolicyRule
	tag      string
	tagged   string
	disabled bool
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
			guard.Disabled = rule.Disabled
			// PF updates the packet's evaluation tag even on a non-quick
			// block. The quick route then needs that exact static match and
			// current alias membership. The scoped quick block ends misses.
			row.tagged = "sy_dnsg_" + digest[:24]
			rows = append(rows, opnsensePolicyPhysicalRow{rule: guard, tag: row.tagged, disabled: rule.Disabled})
		}
		rows = append(rows, row)
	}
	return rows
}

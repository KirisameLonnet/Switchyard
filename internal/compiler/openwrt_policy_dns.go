package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"

	"switchyard/internal/domain"
)

const OpenWrtDNSSetCapacity = 16384

// OpenWrtDNSSetIdentity uses the same name for the resolver output, the two
// packet chains and native readback. A new group or resolver generation uses
// new set names without affecting the existing interface or routing leases.
func OpenWrtDNSSetIdentity(key domain.DNSAddressSetKey) (name, digest string) {
	raw, _ := json.Marshal(key)
	sum := sha256.Sum256(append([]byte("switchyard.mosdns.set.v1\x00"), raw...))
	digest = hex.EncodeToString(sum[:])
	return "sy_dns_" + digest[:24], digest
}

func OpenWrtDNSSetDefinition(key domain.DNSAddressSetKey, timeout uint32) string {
	name, digest := OpenWrtDNSSetIdentity(key)
	addressType := "ipv4_addr"
	if key.Family == domain.PathIPv6 {
		addressType = "ipv6_addr"
	}
	return fmt.Sprintf("set %s { type %s; flags timeout; timeout %ds; size %d; comment %q; }\n",
		name, addressType, timeout, OpenWrtDNSSetCapacity, "switchyard:dns-set:"+digest)
}

func OpenWrtDNSSetDefinitions(keys []domain.DNSAddressSetKey, timeout uint32) string {
	definitions := make([]string, 0, len(keys))
	for _, key := range keys {
		definitions = append(definitions, OpenWrtDNSSetDefinition(key, timeout))
	}
	// Preserve the original IPv4 then IPv6 fragment for a single group.
	if len(keys) > 2 {
		slices.Sort(definitions)
	}
	return strings.Join(definitions, "")
}

// ValidateOpenWrtDNSIntent checks that every ordered rule uses the frozen
// group version from the draft. The native profile has a blocking default.
// An ordered candidate list is allowed: the class compiler turns it into one
// published selector group, exactly as it does for a non-DNS rule.
func ValidateOpenWrtDNSIntent(analysis domain.IntentAnalysis, model OpenWrtPolicyModel) error {
	if model.DNS == nil {
		return ValidateDNSPolicyTarget(analysis, OpenWrtPolicyReleaseCompiler, model.NodeID)
	}
	dns := model.DNS
	mixed := dns.Gate != nil && len(dns.RuleOrder) == 0 && addressClassSetRequired(analysis.Resolved.Policy, len(model.Sources))
	conditions, order, err := openWrtDNSConditionsFor(analysis, model.NodeID, mixed)
	rules := openWrtDNSRuleGroups(dns)
	if err != nil || !slices.Equal(dns.RuleOrder, order) || len(rules) != len(conditions) || dns.Scope.Node.TenantID != model.OwnerTenant {
		return openWrtDNSProfileError(model.NodeID)
	}
	for _, condition := range conditions {
		if rules[condition.RuleID] != condition.Groups[0] {
			return openWrtDNSProfileError(model.NodeID)
		}
	}
	if err := validateOpenWrtDNSCapacity(dns, model.Capacity); err != nil {
		return err
	}
	return nil
}

// validateOpenWrtDNSCapacity refuses a policy above the capacity this node
// measured. It never truncates: an oversized request is an explicit error.
func validateOpenWrtDNSCapacity(dns *domain.OpenWrtDNSPolicy, capacity domain.OpenWrtDNSCapacity) error {
	if capacity == (domain.OpenWrtDNSCapacity{}) {
		// A capability written before measured capacity was declared keeps the
		// compiler's historic ceiling per group and per rule count.
		return nil
	}
	if !capacity.Valid() {
		return openWrtDNSProfileError("")
	}
	// A single ordered rule is canonicalized to an empty RuleOrder, so the
	// rule count comes from the distinct bound rule IDs, never from the
	// optional order list alone.
	rules := make(map[string]bool, len(dns.Routes))
	for _, binding := range dns.Routes {
		rules[binding.RuleID] = true
	}
	if uint32(len(dns.DomainGroups())) > capacity.Groups || uint32(len(rules)) > capacity.Rules {
		return CompileDiagnostic{Code: "unsupported-capability", Field: dnsPolicyTargetField,
			Details: "the policy exceeds the OpenWrt DNS capacity this node measured"}
	}
	return nil
}

func openWrtDNSConditions(analysis domain.IntentAnalysis, node string) ([]domain.DNSRuleCondition, []string, error) {
	return openWrtDNSConditionsFor(analysis, node, false)
}

func openWrtDNSConditionsFor(analysis domain.IntentAnalysis, node string, mixed bool) ([]domain.DNSRuleCondition, []string, error) {
	policy := analysis.Resolved.Policy
	rules, err := orderedPolicyRules(policy)
	if err != nil || len(rules) == 0 || uint32(len(rules)) > domain.MaxOpenWrtDNSRules {
		return nil, nil, openWrtDNSProfileError(node)
	}
	if mixed {
		if len(analysis.DNSConditions) == 0 {
			return nil, nil, openWrtDNSProfileError(node)
		}
	} else if len(rules) != len(analysis.DNSConditions) || policy.Default.Kind != domain.ActionBlock {
		return nil, nil, openWrtDNSProfileError(node)
	}
	byRule := make(map[string]domain.DNSRuleCondition, len(rules))
	for _, condition := range analysis.DNSConditions {
		byRule[condition.RuleID] = condition
	}
	conditions := make([]domain.DNSRuleCondition, 0, len(analysis.DNSConditions))
	order := make([]string, 0, len(analysis.DNSConditions))
	groups := make(map[domain.DNSGroupVersion]bool)
	for _, rule := range rules {
		condition, hasDNS := byRule[rule.ID]
		if mixed && !hasDNS {
			continue
		}
		if len(condition.Groups) != 1 || rule.Action.Kind != domain.ActionRoute ||
			len(rule.Action.Alternatives)+1 > maxLinuxSelectorCandidates {
			return nil, nil, openWrtDNSProfileError(node)
		}
		conditions = append(conditions, condition)
		order = append(order, rule.ID)
		groups[condition.Groups[0]] = true
	}
	if len(groups) > domain.MaxOpenWrtDNSGroups {
		return nil, nil, openWrtDNSProfileError(node)
	}
	if len(order) == 1 {
		order = nil // Keep the canonical program and proof for old releases.
	}
	return conditions, order, nil
}

func openWrtDNSProfileError(node string) error {
	return CompileDiagnostic{Code: "unsupported-capability", Field: dnsPolicyTargetField, NodeID: node,
		Details: "this OpenWrt DNS profile requires one group and one verified egress per ordered rule, with a block default"}
}

func openWrtDNSRuleGroups(dns *domain.OpenWrtDNSPolicy) map[string]domain.DNSGroupVersion {
	if len(dns.AdditionalGroups) >= domain.MaxOpenWrtDNSGroups {
		return nil
	}
	groups := make(map[domain.DNSGroupVersion]bool)
	for _, group := range dns.DomainGroups() {
		matcher, err := NewDNSDomainMatcher(group)
		if err != nil || matcher.Group().Version != group.Version || group.Version.TenantID != dns.Scope.Node.TenantID {
			return nil
		}
		if _, exists := groups[group.Version]; exists {
			return nil
		}
		groups[group.Version] = false
	}
	byRule := make(map[string]domain.DNSGroupVersion)
	for _, binding := range dns.Routes {
		_, exists := groups[binding.Group]
		if previous, seen := byRule[binding.RuleID]; !exists || seen && previous != binding.Group {
			return nil
		}
		groups[binding.Group] = true
		byRule[binding.RuleID] = binding.Group
	}
	for _, used := range groups {
		if !used {
			return nil
		}
	}
	if len(dns.RuleOrder) == 0 {
		if len(byRule) != 1 {
			return nil
		}
		return byRule
	}
	if len(dns.RuleOrder) < 2 || uint32(len(dns.RuleOrder)) > domain.MaxOpenWrtDNSRules || len(dns.RuleOrder) != len(byRule) {
		return nil
	}
	seen := make(map[string]bool, len(dns.RuleOrder))
	for _, id := range dns.RuleOrder {
		if _, exists := byRule[id]; !exists || seen[id] {
			return nil
		}
		seen[id] = true
	}
	return byRule
}

func OpenWrtEffectiveRouting(p domain.OpenWrtPolicyProgram) (domain.LinuxRoutedProgram, error) {
	program := p.Routing
	if slices.ContainsFunc(program.Routes, func(route domain.LinuxRouteSelection) bool { return route.DNSSet != "" }) {
		return domain.LinuxRoutedProgram{}, ErrInvalidPlan
	}
	dns := p.DNS
	if dns == nil {
		return program, nil
	}
	rules := openWrtDNSRuleGroups(dns)
	if rules == nil || !ValidOpenWrtDNSGate(dns.Gate) || !validDNSResolver(dns.Scope) || dns.Scope.Node.NodeID != program.NodeID || dns.Scope.Node.NamespaceID != program.NamespaceID ||
		!validLinuxInterface(dns.IngressDevice) || !validPlanID(dns.ResponseSequence) || dns.TimeoutSeconds == 0 || dns.TimeoutSeconds > 86400 ||
		len(dns.ClientNetworks) == 0 || len(dns.ClientNetworks) > 64 || len(dns.Routes) == 0 || len(program.Routes) == 0 {
		return domain.LinuxRoutedProgram{}, ErrInvalidPlan
	}
	networks := make(map[netip.Prefix]bool, len(dns.ClientNetworks))
	for _, network := range dns.ClientNetworks {
		if !(routeHost(network) || routedUnicastPrefix(network)) || !network.Addr().IsGlobalUnicast() {
			return domain.LinuxRoutedProgram{}, ErrInvalidPlan
		}
		networks[network.Masked()] = false
	}
	if len(networks) != len(dns.ClientNetworks) {
		return domain.LinuxRoutedProgram{}, ErrInvalidPlan
	}
	matchNetwork := func(src, srcLast netip.Addr) (netip.Prefix, bool) {
		for p := range networks {
			if p.Addr().BitLen() != src.BitLen() || p.Addr() != src {
				continue
			}
			if !srcLast.IsValid() && routeHost(p) {
				return p, true
			}
			if srcLast.IsValid() && !routeHost(p) && domain.LastPrefixAddress(p) == srcLast {
				return p, true
			}
		}
		return netip.Prefix{}, false
	}
	if len(dns.RuleOrder) != 0 {
		if len(networks) != len(program.ManagedSources) {
			return domain.LinuxRoutedProgram{}, ErrInvalidPlan
		}
		for _, source := range program.ManagedSources {
			if _, found := networks[source.Source.Masked()]; !found || dns.Gate == nil && source.Interface != dns.IngressDevice || !routeHost(source.Source) {
				return domain.LinuxRoutedProgram{}, ErrInvalidPlan
			}
		}
	}
	bindings := make(map[[2]string]bool, len(dns.Routes))
	for _, binding := range dns.Routes {
		key := [2]string{binding.SubjectID, binding.RuleID}
		if !validPlanID(binding.SubjectID) || !validPlanID(binding.RuleID) {
			return domain.LinuxRoutedProgram{}, ErrInvalidPlan
		}
		bindings[key] = false
	}
	if len(bindings) != len(dns.Routes) {
		return domain.LinuxRoutedProgram{}, ErrInvalidPlan
	}
	program.Routes = slices.Clone(program.Routes)
	rank := make(map[string]int, len(dns.RuleOrder))
	for i, id := range dns.RuleOrder {
		rank[id] = i
	}
	previousRank := 0
	for i := range program.Routes {
		route := &program.Routes[i]
		key := [2]string{route.SubjectID, route.RuleID}
		_, bound := bindings[key]
		matchedNet, source := matchNetwork(route.Source, route.SourceLast)
		if !bound {
			if dns.Gate != nil && len(dns.RuleOrder) == 0 && route.Ordered {
				continue
			}
			return domain.LinuxRoutedProgram{}, ErrInvalidPlan
		}
		if !source || dns.Gate == nil && route.Ingress != dns.IngressDevice ||
			(dns.Gate == nil && route.SourceLast.IsValid()) || rank[route.RuleID] < previousRank {
			return domain.LinuxRoutedProgram{}, ErrInvalidPlan
		}
		previousRank = rank[route.RuleID]
		bindings[key], networks[matchedNet] = true, true
		family := domain.PathIPv4
		if route.Source.Is6() {
			family = domain.PathIPv6
		}
		route.DNSSet, _ = OpenWrtDNSSetIdentity(domain.DNSAddressSetKey{Resolver: dns.Scope, Group: rules[route.RuleID], Family: family})
	}
	if len(dns.RuleOrder) == 0 {
		for _, used := range bindings {
			if !used {
				return domain.LinuxRoutedProgram{}, ErrInvalidPlan
			}
		}
		for _, used := range networks {
			if !used {
				return domain.LinuxRoutedProgram{}, ErrInvalidPlan
			}
		}
	}
	return program, nil
}

func ValidOpenWrtDNSPreparation(p domain.OpenWrtPolicyPreparation) bool {
	next, previous := p.Candidate.Program.DNS, p.Candidate.PreviousDNS
	if next == nil && previous == nil {
		return p.DNS == nil
	}
	if previous != nil {
		if openWrtDNSRuleGroups(previous) == nil ||
			!validDNSResolver(previous.Scope) || previous.Scope.Node.NodeID != p.Candidate.Program.Routing.NodeID ||
			previous.Scope.Node.NamespaceID != p.Candidate.Program.Routing.NamespaceID ||
			!validLinuxInterface(previous.IngressDevice) || previous.IngressDevice != p.Expected.L3Device ||
			!validPlanID(previous.ResponseSequence) || previous.TimeoutSeconds == 0 || previous.TimeoutSeconds > 86400 ||
			len(previous.ClientNetworks) == 0 || len(previous.ClientNetworks) > 64 ||
			next == nil && p.Candidate.Program.RemovalOf == "" {
			return false
		}
		if !ValidOpenWrtDNSGate(previous.Gate) {
			return false
		}
		if next != nil && (!reflect.DeepEqual(next.Gate, previous.Gate) || next.Scope != previous.Scope || next.IngressDevice != previous.IngressDevice ||
			next.ResponseSequence != previous.ResponseSequence || next.TimeoutSeconds != previous.TimeoutSeconds ||
			!slices.Equal(next.ClientNetworks, previous.ClientNetworks)) {
			return false
		}
	}
	return p.DNS != nil && ValidOpenWrtDNSConfigName(p.DNS.ConfigFilename) && validPathDigest(p.DNS.ConfigDigest) &&
		validPathDigest(p.DNS.OriginalDigest) && validPathDigest(p.DNS.CandidateDigest) &&
		(p.DNS.OriginalDigest != p.DNS.CandidateDigest || previous != nil && next != nil)
}

func ValidOpenWrtDNSConfigName(name string) bool {
	base, ok := strings.CutSuffix(name, ".yaml")
	if !ok {
		base, ok = strings.CutSuffix(name, ".yml")
	}
	return ok && base != "" && len(base) <= 96 && !strings.ContainsFunc(base, func(ch rune) bool {
		return !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_')
	})
}

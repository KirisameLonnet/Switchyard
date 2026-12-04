package compiler

import (
	"net/netip"
	"reflect"
	"slices"
	"strings"

	"switchyard/internal/domain"
)

func pfPolicyScope(p domain.OPNsensePolicyPreparation) RouteScope {
	return RouteScope{p.Program.Model.NodeID, p.Program.Model.NamespaceID}
}

func validMeshPFPreparation(tenant string, capability OPNsensePolicyCapabilities) bool {
	p := capability.Preparation
	return capability.SchemaVersion == OPNsensePolicyCapabilitiesSchema && capability.EnrolledExecutionVerified &&
		p.Program.Model.NamespaceID == "root" && validOPNsensePolicyScope(tenant, p.Program.Model) &&
		ValidOPNsensePolicyPreparation(p) &&
		(p.Program.DNS == nil || p.DNS != nil && ValidOPNsenseDNSResolver(p.Program.Model))
}

func preparedPFRuleMatches(rule domain.OPNsensePolicyRule, facts domain.InventoryOPNsensePreparedPath) bool {
	return rule.Action == domain.ActionRoute && rule.UUID == facts.RuleUUID &&
		rule.Source == netip.PrefixFrom(facts.Return.Destination, facts.Return.Destination.BitLen()) && rule.Device == facts.Return.Device &&
		len(rule.Destinations) == 1 && rule.Destinations[0] == netip.PrefixFrom(facts.Destination, facts.Destination.BitLen()) &&
		rule.Protocol != nil && *rule.Protocol == facts.Protocol && rule.Ports != nil &&
		rule.Ports.First == facts.DestinationPort && rule.Ports.Last == facts.DestinationPort &&
		rule.Gateway != nil && rule.Gateway.Device == facts.NextHop.Device && rule.Gateway.NextHop == facts.NextHop.Destination
}

func stagedPFPreparations(tenant string, preparations []OPNsensePolicyCapabilities, pins []MeshPathPin) ([]OPNsenseStagedPlan, error) {
	plans := make([]OPNsenseStagedPlan, 0, len(preparations))
	nodes := map[string]bool{}
	for _, capability := range preparations {
		p := capability.Preparation
		scope := pfPolicyScope(p)
		if !validMeshPFPreparation(tenant, capability) || nodes[scope.NodeID] {
			return nil, mixedPathDiagnostic(scope, "the PF native preparation is invalid or duplicated")
		}
		nodes[scope.NodeID] = true
		plan := OPNsenseStagedPlan{Native: OPNsenseNativePlan{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, Policy: &p}}
		for _, source := range opnsensePolicyPlanSources(p) {
			plan.Native.ManagedIngress = append(plan.Native.ManagedIngress, OPNsenseManagedIngress{
				SubjectID: source.SubjectID, Device: source.Device, Source: source.Source.Addr()})
		}
		for _, pin := range pins {
			if pin.Forward[0] == scope && pin.PreparedPFOrigin.Valid() {
				plan.PreparedPaths = append(plan.PreparedPaths, pin.PreparedPFOrigin)
			}
		}
		if !validStagedPreparedPF(tenant, plan) {
			return nil, mixedPathDiagnostic(scope, "the proposed paths do not cover the exact prepared PF passes")
		}
		plans = append(plans, plan)
	}
	for _, pin := range pins {
		if pin.PreparedPFOrigin.Valid() && !nodes[pin.Forward[0].NodeID] {
			return nil, mixedPathDiagnostic(pin.Forward[0], "the proposed PF origin has no signed native preparation")
		}
	}
	return plans, nil
}

func validStagedPreparedPF(tenant string, plan OPNsenseStagedPlan) bool {
	if !validOPNsensePolicyPlan(plan.Native, tenant) || plan.Native.Policy.ContinuationProtection != nil || len(plan.ReturnPaths)+len(plan.LinuxTransitReturns) != 0 {
		return false
	}
	prep := *plan.Native.Policy
	model := prep.Program.Model
	if model.NamespaceID != "root" {
		return false
	}
	if OPNsensePolicyWithdrawsMesh(prep) {
		return len(plan.PreparedPaths) == 0
	}
	if len(plan.PreparedPaths) == 0 {
		return false
	}
	digest := prep.Digest()
	paths := make(map[string]domain.InventoryOPNsensePreparedPath, len(plan.PreparedPaths))
	for _, path := range plan.PreparedPaths {
		if !path.Valid() || path.PreparationDigest != digest || paths[path.RuleUUID].RuleUUID != "" {
			return false
		}
		paths[path.RuleUUID] = path
	}
	local := OPNsensePolicyLocalProgram(prep)
	for _, rule := range prep.Program.Rules {
		if rule.Action != domain.ActionRoute || local != nil && isOPNsenseLocalRule(*local, rule) {
			continue
		}
		if path, exists := paths[rule.UUID]; !exists || !preparedPFRuleMatches(rule, path) {
			return false
		}
		delete(paths, rule.UUID)
	}
	return len(paths) == 0
}

func validStagedPreparedPFPolicy(tenant string, policy domain.Policy, conditions []domain.DNSRuleCondition, pins []MeshPathPin, plan OPNsenseStagedPlan) bool {
	if !validStagedPreparedPF(tenant, plan) {
		return false
	}
	prep := *plan.Native.Policy
	native := OPNsensePolicyMeshAffectedProgram(prep, prep.Program)
	scope := plan.Native.scope()
	if OPNsensePolicyWithdrawsMesh(prep) {
		return !slices.ContainsFunc(pins, func(pin MeshPathPin) bool {
			return slices.Contains(pin.Forward, scope) || slices.Contains(pin.Return, scope)
		})
	}
	exits := make(map[domain.OPNsensePolicySource]map[string]string)
	witnessed := 0
	for _, pin := range pins {
		if pin.Forward[0] != scope {
			continue
		}
		if !slices.Contains(plan.PreparedPaths, pin.PreparedPFOrigin) {
			return false
		}
		index := slices.IndexFunc(native.Rules, func(r domain.OPNsensePolicyRule) bool { return r.UUID == pin.PreparedPFOrigin.RuleUUID })
		if index < 0 {
			return false
		}
		rule := native.Rules[index]
		if !matchesPreparedPFSubject(tenant, scope, pin, rule.SubjectID) ||
			rule.Source.Addr().BitLen() != rule.Gateway.NextHop.BitLen() {
			return false
		}
		conditionIndex := slices.IndexFunc(conditions, func(condition domain.DNSRuleCondition) bool { return condition.RuleID == rule.RuleID })
		if conditionIndex >= 0 || rule.DNSAlias != "" {
			resolver := native.Model.DNSResolver
			if conditionIndex < 0 || resolver == nil || len(conditions[conditionIndex].Groups) != 1 ||
				resolver.Scope.IngressPointID != pin.OriginIngressPointID || resolver.IngressDevice != rule.Device {
				return false
			}
			alias, _ := OPNsenseDNSAliasIdentity(resolver.Scope, conditions[conditionIndex].Groups[0])
			if rule.DNSAlias != alias {
				return false
			}
		}
		source := domain.OPNsensePolicySource{
			SubjectID: rule.SubjectID, InterfaceKey: rule.InterfaceKey, Device: rule.Device, Source: rule.Source,
		}
		if exits[source] == nil {
			exits[source] = make(map[string]string)
		}
		previous := exits[source][pin.EgressID]
		if previous != "" && previous != rule.EgressID {
			return false
		}
		exits[source][pin.EgressID] = rule.EgressID
		witnessed++
	}
	if witnessed != len(plan.PreparedPaths) {
		return false
	}
	sourcePolicy := func(source domain.OPNsensePolicySource) domain.Policy {
		local := policy
		local.Rules = make([]domain.Rule, 0, len(policy.Rules))
		for _, rule := range policy.Rules {
			match := &rule.Match
			address := source.Source.Addr()
			if len(match.Sources) > 0 && (!match.NegateSources || hasFamily(match.Sources, address)) {
				if containsIP(match.Sources, address) == match.NegateSources {
					continue
				}
				match.Sources, match.NegateSources = nil, false
			}
			if rule.Action.Kind == domain.ActionRoute {
				rule.Action.Egress = exits[source][rule.Action.Egress]
			}
			local.Rules = append(local.Rules, rule)
		}
		return local
	}
	var expected domain.OPNsensePolicyProgram
	var err error
	if native.DNS == nil {
		expected, err = compileOPNsensePolicyProgram(tenant, native.Model, sourcePolicy)
	} else {
		for _, condition := range native.DNS.Conditions {
			if !slices.ContainsFunc(conditions, func(selected domain.DNSRuleCondition) bool {
				return reflect.DeepEqual(selected, condition)
			}) {
				return false
			}
		}
		for _, source := range native.Model.Sources {
			local := sourcePolicy(source)
			model := native.Model
			model.Sources = []domain.OPNsensePolicySource{source}
			analysis := domain.IntentAnalysis{Resolved: domain.ResolvedPolicy{TenantID: tenant, Policy: local}}
			var groups []domain.DNSDomainGroup
			for _, condition := range native.DNS.Conditions {
				if !slices.ContainsFunc(local.Rules, func(rule domain.Rule) bool { return rule.ID == condition.RuleID }) {
					continue
				}
				analysis.DNSConditions = append(analysis.DNSConditions, condition)
				for _, group := range native.DNS.Groups {
					if group.Version == condition.Groups[0] && !slices.ContainsFunc(groups, func(g domain.DNSDomainGroup) bool { return g.Version == group.Version }) {
						groups = append(groups, group)
					}
				}
			}
			var scoped domain.OPNsensePolicyProgram
			if len(analysis.DNSConditions) == 0 {
				scoped, err = CompileOPNsensePolicyProgram(tenant, local, model)
			} else {
				dns := &domain.OPNsenseDNSPolicy{Groups: groups, Conditions: analysis.DNSConditions, ScopedMesh: native.DNS.ScopedMesh}
				if !validOPNsenseDNSPolicy(model, dns) {
					return false
				}
				resolver := model.DNSResolver
				scoped, err = compileOPNsenseDNSPolicyProgram(analysis, model, resolver.Scope, resolver.IngressDevice, dns.ScopedMesh)
			}
			if err != nil {
				return false
			}
			expected.Rules = append(expected.Rules, scoped.Rules...)
		}
	}
	if err != nil {
		return false
	}
	// PF ordering remains significant within a source. Rules for two
	// distinct interface/host pairs cannot match the same packet.
	bySource := func(rules []domain.OPNsensePolicyRule) []domain.OPNsensePolicyRule {
		grouped := slices.Clone(rules)
		slices.SortStableFunc(grouped, func(a, b domain.OPNsensePolicyRule) int {
			if device := strings.Compare(a.Device, b.Device); device != 0 {
				return device
			}
			return a.Source.Addr().Compare(b.Source.Addr())
		})
		return grouped
	}
	return slices.EqualFunc(bySource(expected.Rules), bySource(native.Rules), func(a, b domain.OPNsensePolicyRule) bool {
		// The node preflight and global policy may use different editor IDs.
		a.UUID, a.RuleID, b.UUID, b.RuleID = "", "", "", ""
		return reflect.DeepEqual(a, b)
	})
}

func OPNsensePolicyWithdrawsMesh(p domain.OPNsensePolicyPreparation) bool {
	return p.Removal != nil || p.WithdrawFrom != nil && OPNsensePolicyLocalProgram(p) != nil &&
		len(OPNsensePolicyMeshAffectedProgram(p, p.Program).Model.Sources) == 0
}

func matchesPreparedPFSubject(tenant string, scope RouteScope, pin MeshPathPin, nativeSubject string) bool {
	if pin.SubjectID == nativeSubject {
		return true
	}
	subject := domain.RoleBindingSubject{TenantID: tenant, NodeID: scope.NodeID,
		IngressPointID: pin.OriginIngressPointID, SubjectID: pin.SubjectID}
	return subject.Valid() && domain.RoleBindingResourceID(subject) == nativeSubject
}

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
		p.DNS == nil && p.Program.DNS == nil && p.Program.Model.DNSResolver == nil &&
		ValidOPNsensePolicyPreparation(p)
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
	if !validOPNsensePolicyPlan(plan.Native, tenant) || len(plan.ReturnPaths)+len(plan.LinuxTransitReturns) != 0 {
		return false
	}
	prep := *plan.Native.Policy
	model := prep.Program.Model
	if model.NamespaceID != "root" || prep.DNS != nil || prep.Program.DNS != nil || model.DNSResolver != nil {
		return false
	}
	if prep.Removal != nil {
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
	for _, rule := range prep.Program.Rules {
		if rule.Action != domain.ActionRoute {
			continue
		}
		if path, exists := paths[rule.UUID]; !exists || !preparedPFRuleMatches(rule, path) {
			return false
		}
		delete(paths, rule.UUID)
	}
	return len(paths) == 0
}

func validStagedPreparedPFPolicy(tenant string, policy domain.Policy, pins []MeshPathPin, plan OPNsenseStagedPlan) bool {
	if !validStagedPreparedPF(tenant, plan) {
		return false
	}
	native := plan.Native.Policy.Program
	scope := plan.Native.scope()
	if plan.Native.Policy.Removal != nil {
		return !slices.ContainsFunc(pins, func(pin MeshPathPin) bool {
			return slices.Contains(pin.Forward, scope) || slices.Contains(pin.Return, scope)
		})
	}
	exits := make(map[string]map[string]string)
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
		if !matchesPreparedPFSubject(tenant, scope, pin, rule.SubjectID) {
			return false
		}
		if exits[rule.SubjectID] == nil {
			exits[rule.SubjectID] = make(map[string]string)
		}
		previous := exits[rule.SubjectID][pin.EgressID]
		if previous != "" && previous != rule.EgressID {
			return false
		}
		exits[rule.SubjectID][pin.EgressID] = rule.EgressID
		witnessed++
	}
	if witnessed != len(plan.PreparedPaths) {
		return false
	}
	expected, err := compileOPNsensePolicyProgram(tenant, native.Model, func(source domain.OPNsensePolicySource) domain.Policy {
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
				rule.Action.Egress = exits[source.SubjectID][rule.Action.Egress]
			}
			local.Rules = append(local.Rules, rule)
		}
		return local
	})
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

func matchesPreparedPFSubject(tenant string, scope RouteScope, pin MeshPathPin, nativeSubject string) bool {
	if pin.SubjectID == nativeSubject {
		return true
	}
	subject := domain.RoleBindingSubject{TenantID: tenant, NodeID: scope.NodeID,
		IngressPointID: pin.OriginIngressPointID, SubjectID: pin.SubjectID}
	return subject.Valid() && domain.RoleBindingResourceID(subject) == nativeSubject
}

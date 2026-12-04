package compiler

import (
	"encoding/json"
	"math"
	"net/netip"
	"reflect"
	"slices"

	"switchyard/internal/domain"
)

func linuxMeshDNSUnsupported(reason string) error {
	return CompileDiagnostic{Code: "unsupported-capability", Field: dnsPolicyTargetField, Details: reason}
}

func validateLinuxMeshDNSCapabilities(tenant string, data mixedMeshCapabilities) error {
	if len(data.LinuxDNSResolvers) == 0 && len(data.LinuxDNSGroups) == 0 {
		return nil
	}
	if len(data.MeshPools) == 0 || len(data.LinuxDNS) != 0 || len(data.OPNsense) != 0 && string(data.OPNsense) != "null" ||
		len(data.LinuxDNSResolvers) > MaxPathTraceStates || len(data.LinuxDNSGroups) > domain.DNSRuntimeGroupLimit {
		return linuxMeshDNSUnsupported("DNS resolvers require automatic Linux mesh leases")
	}
	seen := map[domain.NodeRecoveryScope]bool{}
	for _, profile := range data.LinuxDNSResolvers {
		node := profile.Scope.Node
		if !validDNSResolver(profile.Scope) || node.TenantID != tenant || !validLinuxInterface(profile.IngressDevice) ||
			profile.TimeoutSeconds == 0 || profile.TimeoutSeconds > 86400 || seen[node] ||
			!slices.ContainsFunc(data.MeshPools, func(pool LinuxMeshAllocation) bool {
				return pool.Scope.NodeID == node.NodeID && pool.Scope.NamespaceID == node.NamespaceID
			}) {
			return linuxMeshDNSUnsupported("the resolver must belong to one registered Linux mesh ingress")
		}
		seen[node] = true
	}
	if len(seen) == 0 {
		return linuxMeshDNSUnsupported("no Linux mesh resolver is registered")
	}
	return nil
}

// MeshDNSPublicationReferences separates DNS groups to freeze for Linux from
// groups already frozen in the prepared PF program. Both require authorization.
func MeshDNSPublicationReferences(inputs domain.CompilationInputs, candidate []byte, revision uint64) (linux, preparedPF []domain.DNSGroupVersion, err error) {
	version, _ := ReleaseCompilerVersion(inputs.Capabilities)
	if version != MixedRouteReleaseCompilerV3 {
		return nil, nil, nil
	}
	data, err := decodeMixedMeshCapabilities(inputs.Capabilities)
	if err != nil {
		return nil, nil, err
	}
	analysis, err := preparationDraftAnalysis(inputs, candidate, revision)
	if err != nil {
		return nil, nil, err
	}
	if revision != 0 && len(data.LinuxDNS) != 0 {
		return nil, nil, linuxMeshDNSUnsupported("operator-provisioned DNS attachments cannot be replaced by a mesh policy")
	}
	if len(analysis.DNSConditions) == 0 {
		return nil, nil, nil
	}
	if len(data.MeshPools) == 0 && len(data.PreparedPF) != 0 && len(data.Mesh) != 0 {
		pins, err := meshPathPins(inputs.TenantID, data.Mesh)
		if err != nil {
			return nil, nil, err
		}
		if directPreparedAppliancePaths(pins) {
			refs, err := directPFMeshDNSReferences(inputs.TenantID, data.PreparedPF, pins, analysis)
			return nil, refs, err
		}
	}
	if len(data.LinuxDNSResolvers) == 0 {
		return nil, nil, linuxMeshDNSUnsupported("no Linux mesh resolver is registered")
	}
	refs, err := linuxMeshDNSRuleReferences(analysis)
	return refs, nil, err
}

func directPFMeshDNSReferences(tenant string, preparations []OPNsensePolicyCapabilities, pins []MeshPathPin, analysis domain.IntentAnalysis) ([]domain.DNSGroupVersion, error) {
	plans, err := stagedPFPreparations(tenant, preparations, pins)
	if err != nil {
		return nil, err
	}
	var covered []domain.DNSRuleCondition
	for _, plan := range plans {
		if !validStagedPreparedPFPolicy(tenant, analysis.Resolved.Policy, analysis.DNSConditions, pins, plan) {
			return nil, mixedPathDiagnostic(plan.Native.scope(), "the prepared PF program does not match the candidate policy and DNS groups")
		}
		preparation := plan.Native.Policy
		program := OPNsenseMeshAffectedProgram(preparation.Program, preparation.MeshLocal)
		if program.DNS == nil {
			continue
		}
		for _, condition := range program.DNS.Conditions {
			if slices.ContainsFunc(program.Rules, func(rule domain.OPNsensePolicyRule) bool {
				return rule.Action == domain.ActionRoute && rule.RuleID == condition.RuleID && rule.DNSAlias != ""
			}) {
				covered = append(covered, condition)
			}
		}
	}
	var refs []domain.DNSGroupVersion
	for _, condition := range analysis.DNSConditions {
		if len(condition.Groups) != 1 || !slices.ContainsFunc(covered, func(prepared domain.DNSRuleCondition) bool {
			return reflect.DeepEqual(condition, prepared)
		}) {
			return nil, CompileDiagnostic{Code: "native-preparation-required", Field: dnsPolicyTargetField,
				Details: "the DNS predicate does not match the exact group version in a prepared PF route"}
		}
		if ref := condition.Groups[0]; !slices.Contains(refs, ref) {
			refs = append(refs, ref)
		}
	}
	return refs, nil
}

func linuxMeshDNSRuleReferences(analysis domain.IntentAnalysis) ([]domain.DNSGroupVersion, error) {
	var references []domain.DNSGroupVersion
	for _, condition := range analysis.DNSConditions {
		if len(condition.Groups) != 1 {
			return nil, linuxMeshDNSUnsupported("each Linux mesh route requires one destination domain group")
		}
		ref := condition.Groups[0]
		if !slices.Contains(references, ref) {
			references = append(references, ref)
		}
	}
	if len(references) > domain.DNSRuntimeGroupLimit {
		return nil, linuxMeshDNSUnsupported("too many domain groups for one Linux mesh publication")
	}
	return references, nil
}

// WithLinuxMeshDNSGroups freezes immutable domain records alongside the verified
// path generation. It never changes the Linux leases or resolver identity.
func WithLinuxMeshDNSGroups(inputs domain.CompilationInputs, groups []domain.DNSDomainGroup) (domain.CompilationInputs, error) {
	data, err := decodeMixedMeshCapabilities(inputs.Capabilities)
	if err != nil || inputs.Generation == ^uint64(0) {
		return domain.CompilationInputs{}, ErrCompile
	}
	data.LinuxDNSGroups = groups
	if err := validateLinuxMeshDNSCapabilities(inputs.TenantID, data); err != nil {
		return domain.CompilationInputs{}, err
	}
	raw, err := json.Marshal(data)
	if err != nil || len(raw) > MaxIntentSnapshotBytes {
		return domain.CompilationInputs{}, ErrCompile
	}
	inputs.Generation++
	inputs.Capabilities.Content = raw
	inputs.Capabilities.Digest = policyDigest(raw)
	return inputs, nil
}

func CompilationInputsContainPinnedLinuxMeshDNS(inputs domain.CompilationInputs) bool {
	data, err := decodeMixedMeshCapabilities(inputs.Capabilities)
	return err == nil && len(data.LinuxDNSGroups) != 0
}

func bindLinuxMeshDNS(analysis domain.IntentAnalysis, capabilities domain.Snapshot, pins []MeshPathPin, plans []LinuxStagedPlan) error {
	if len(analysis.DNSConditions) == 0 {
		return nil
	}
	data, err := decodeMixedMeshCapabilities(capabilities)
	if err != nil || len(data.LinuxDNSResolvers) == 0 || len(data.Mesh) == 0 {
		return linuxMeshDNSUnsupported("no Linux mesh resolver is registered")
	}
	baseRevision := data.Mesh[0].BaseRevision
	for _, path := range data.Mesh {
		if path.BaseRevision != baseRevision {
			return linuxMeshDNSUnsupported("DNS routes were prepared against different policy revisions")
		}
	}
	refs, err := linuxMeshDNSRuleReferences(analysis)
	if err != nil {
		return err
	}
	if len(refs) != len(data.LinuxDNSGroups) {
		return linuxMeshDNSUnsupported("the publication did not freeze all selected domain groups")
	}
	groups := make(map[domain.DNSGroupVersion]domain.DNSDomainGroup, len(refs))
	for i, group := range data.LinuxDNSGroups {
		matcher, err := NewDNSDomainMatcher(group)
		if err != nil || group.Version != refs[i] || !reflect.DeepEqual(matcher.Group(), group) ||
			slices.ContainsFunc(group.Include, nonSuffixDNSPattern) || slices.ContainsFunc(group.Exclude, nonSuffixDNSPattern) {
			return linuxMeshDNSUnsupported("the Linux resolver cannot represent the selected domain group")
		}
		groups[group.Version] = group
	}
	byRule, err := linuxMeshDNSRules(analysis)
	if err != nil {
		return err
	}
	attached := make(map[string]bool, len(byRule))
	for i := range plans {
		plan := &plans[i]
		for _, route := range plan.Program.Routes {
			group, conditional := byRule[route.RuleID]
			if !conditional {
				continue
			}
			hop, err := meshDNSRouteHop(plan.scope(), route, pins)
			if err != nil {
				return err
			}
			if hop == 0 {
				profile := slices.IndexFunc(data.LinuxDNSResolvers, func(profile domain.LinuxMeshDNSResolver) bool {
					node := profile.Scope.Node
					return node.NodeID == plan.Program.NodeID && node.NamespaceID == plan.Program.NamespaceID && profile.IngressDevice == route.Ingress
				})
				if profile < 0 {
					return linuxMeshDNSUnsupported("the DNS rule's verified ingress has no matching resolver")
				}
				resolver := data.LinuxDNSResolvers[profile]
				if resolver.Scope.Generation > math.MaxUint64-baseRevision {
					return linuxMeshDNSUnsupported("DNS resolver generation is exhausted")
				}
				resolver.Scope.Generation += baseRevision
				bindMeshDNSGroup(plan, resolver, route, groups[group])
				attached[route.RuleID] = true
			}
		}
		if !plan.validDNS(analysis.Resolved.TenantID) {
			return linuxMeshDNSUnsupported("DNS filtering requires the same leased nftables table for both ingress chains")
		}
	}
	if len(attached) != len(byRule) {
		return linuxMeshDNSUnsupported("every DNS rule needs a verified route at its originating Linux ingress")
	}
	return nil
}

func linuxMeshDNSRules(analysis domain.IntentAnalysis) (map[string]domain.DNSGroupVersion, error) {
	policy := analysis.Resolved.Policy
	refs := make(map[string]domain.DNSGroupVersion, len(analysis.DNSConditions))
	for _, condition := range analysis.DNSConditions {
		refs[condition.RuleID] = condition.Groups[0]
	}
	for _, rule := range policy.Rules {
		if _, conditional := refs[rule.ID]; !conditional {
			continue
		}
		if policy.Default == nil || policy.Default.Kind != domain.ActionBlock || rule.Action.Kind != domain.ActionRoute ||
			len(rule.Action.Alternatives) != 0 || len(rule.Match.Destinations) == 0 || rule.Match.NegateDestinations ||
			slices.ContainsFunc(rule.Match.Destinations, func(p netip.Prefix) bool { return !routeHost(p) }) {
			return nil, linuxMeshDNSUnsupported("a Linux mesh DNS rule requires exact prepared destinations and a blocked default")
		}
		if slices.ContainsFunc(policy.Rules, func(other domain.Rule) bool {
			return other.ID != rule.ID && other.Action.Kind == domain.ActionRoute &&
				dnsPolicyAddressesOverlap(rule.Match.Sources, rule.Match.NegateSources, other.Match.Sources, other.Match.NegateSources) &&
				dnsPolicyAddressesOverlap(rule.Match.Destinations, false, other.Match.Destinations, other.Match.NegateDestinations)
		}) {
			return nil, linuxMeshDNSUnsupported("overlapping Linux mesh routes require ordered native DNS evaluation")
		}
	}
	return refs, nil
}

func dnsPolicyAddressesOverlap(left []netip.Prefix, negateLeft bool, right []netip.Prefix, negateRight bool) bool {
	if negateLeft || negateRight || len(left) == 0 || len(right) == 0 {
		return true
	}
	return slices.ContainsFunc(left, func(a netip.Prefix) bool {
		return slices.ContainsFunc(right, a.Overlaps)
	})
}

func meshDNSRouteHop(scope RouteScope, route domain.LinuxRouteSelection, pins []MeshPathPin) (int, error) {
	found := -1
	for _, path := range pins {
		if path.EgressID != route.EgressID || path.Source != route.Source || route.LastSource() != path.Source ||
			path.Destination != route.Destination || route.LastDestination() != path.Destination {
			continue
		}
		hop := slices.Index(path.Forward, scope)
		if hop < 0 || path.ForwardNative[hop].Ingress != route.Ingress || hop == 0 && path.SubjectID != route.SubjectID {
			continue
		}
		if found >= 0 && (found == 0) != (hop == 0) {
			return -1, linuxMeshDNSUnsupported("an interface cannot treat the same DNS route as both origin and transit")
		}
		found = hop
	}
	if found == -1 {
		return -1, linuxMeshDNSUnsupported("a DNS route is missing its verified origin or transit path")
	}
	return found, nil
}

func bindMeshDNSGroup(plan *LinuxStagedPlan, profile domain.LinuxMeshDNSResolver, route domain.LinuxRouteSelection, group domain.DNSDomainGroup) {
	if plan.DNS == nil {
		plan.DNS = &domain.LinuxStagedDNSPlan{Scope: profile.Scope, IngressDevice: profile.IngressDevice, TimeoutSeconds: profile.TimeoutSeconds}
	}
	dns := plan.DNS
	if !slices.ContainsFunc(dns.Groups, func(pinned domain.DNSDomainGroup) bool { return pinned.Version == group.Version }) {
		dns.Groups = append(dns.Groups, group)
	}
	binding := domain.LinuxDNSBinding{SubjectID: route.SubjectID, RuleID: route.RuleID, Group: group.Version}
	if !slices.Contains(dns.Routes, binding) {
		dns.Routes = append(dns.Routes, binding)
	}
}

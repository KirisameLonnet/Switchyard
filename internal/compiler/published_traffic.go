package compiler

import (
	"encoding/json"
	"net/netip"
	"slices"

	"switchyard/internal/domain"
)

// PublishedTraffic keeps the authorized artifact on the server. A missing
// flow requests the compiled source choices within exactly one node scope.
type PublishedTrafficQuery struct {
	NodeID, NamespaceID, RoleID, IngressPointID string
	SubjectID, Interface                        string
	Flow                                        domain.Flow
}

type PublishedTraffic struct {
	Sources                            []domain.LinuxForwardBlock
	Explanation                        CompiledTrafficExplanation
	EgressID, EgressInterface, Gateway string
	Unavailable                        string
}

type publishedTrafficPlan struct {
	sources []domain.LinuxForwardBlock
	explain func(CompiledPacket) (PublishedTraffic, error)
}

func InspectPublishedTraffic(raw []byte, tenant, resource, hash string, q PublishedTrafficQuery) (PublishedTraffic, error) {
	var out PublishedTraffic
	if len(raw) == 0 {
		out.Unavailable = "no-published-policy"
		return out, nil
	}
	plan, reason, err := readPublishedTrafficPlan(raw, tenant, resource, hash, q.NodeID, q.NamespaceID)
	if err != nil || reason != "" {
		out.Unavailable = reason
		return out, err
	}
	roleResource := ""
	if q.RoleID != "" {
		roleResource = domain.RoleBindingResourceID(domain.RoleBindingSubject{TenantID: tenant, NodeID: q.NodeID, IngressPointID: q.IngressPointID, SubjectID: q.RoleID})
	}
	for _, s := range plan.sources {
		if q.RoleID == "" || s.SubjectID == q.RoleID || s.SubjectID == roleResource {
			out.Sources = append(out.Sources, s)
		}
	}
	if len(out.Sources) == 0 {
		out.Unavailable = "source-not-managed"
		return out, nil
	}
	if !q.Flow.Destination.IsValid() {
		return out, nil
	}
	count := 0
	for _, s := range out.Sources {
		if s.SubjectID == q.SubjectID && s.Interface == q.Interface && s.Source.Contains(q.Flow.Source) {
			count++
		}
	}
	if count != 1 {
		out.Unavailable = "source-not-managed"
		return out, nil
	}
	result, err := plan.explain(CompiledPacket{NodeID: q.NodeID, NamespaceID: q.NamespaceID, Interface: q.Interface, SubjectID: q.SubjectID, Flow: q.Flow})
	if err == ErrUnprovenIngress {
		result.Unavailable, err = "destination-not-managed", nil
	}
	if domain.IsRoleBindingResourceID(q.SubjectID) && result.Explanation.RuleID == projectDeviceRule(q.SubjectID, domain.Rule{}, nil, 0).ID {
		result.Explanation.Default = true
	}
	result.Sources = out.Sources
	return result, err
}

func readPublishedTrafficPlan(raw []byte, tenant, resource, hash, node, namespace string) (publishedTrafficPlan, string, error) {
	var plan publishedTrafficPlan
	var header struct {
		SchemaVersion string `json:"schemaVersion"`
	}
	if len(raw) > maxPlanIRBytes || json.Unmarshal(raw, &header) != nil || !validPathDigest(hash) {
		return plan, "", ErrInvalidPlan
	}
	wrap := func(p CompiledPacket) (PublishedTraffic, error) {
		e, err := ExplainCompiledTraffic(raw, tenant, hash, p)
		result := PublishedTraffic{Explanation: e}
		if e.Route != nil {
			result.EgressID, result.EgressInterface = e.Route.EgressID, e.Route.Egress
			if e.Route.Gateway.IsValid() {
				result.Gateway = e.Route.Gateway.String()
			}
		} else if len(e.PlannedPFGateways) != 0 {
			candidate := e.PlannedPFGateways[0]
			result.EgressID, result.EgressInterface = candidate.EgressID, candidate.Evidence.Rule.TargetGateway.Device
			result.Gateway = candidate.Evidence.Rule.TargetGateway.NextHop.String()
		}
		return result, err
	}
	scope := RouteScope{node, namespace}
	switch {
	case IsStagedRoutePlan(header.SchemaVersion):
		verified, err := verifyMixedRouteArtifactV2(raw, tenant, hash)
		if err != nil {
			return plan, "", err
		}
		for _, native := range verified.Linux {
			if native.scope() == scope {
				return publishedTrafficPlan{native.Program.ManagedSources, wrap}, "", nil
			}
		}
		for _, native := range verified.OPNsense {
			if native.Native.scope() == scope {
				if native.Native.Policy != nil {
					return publishedTrafficPlan{pfTraceSources(native.Native), func(p CompiledPacket) (PublishedTraffic, error) {
						return explainStagedPFPolicy(verified.Inputs, verified.IR.Mesh, native, p)
					}}, "", nil
				}
				return publishedTrafficPlan{pfTraceSources(native.Native), wrap}, "", nil
			}
		}
		for _, native := range verified.OpenWrt {
			if native.scope() == scope {
				return publishedTrafficPlan{native.Model.Sources, wrap}, "", nil
			}
		}
	case header.SchemaVersion == OpenWrtPolicyReleaseSchema:
		verified, err := VerifyOpenWrtPolicyRelease(raw, tenant, hash)
		if err != nil {
			return plan, "", err
		}
		program := verified.NativePlan.Preparation.Candidate.Program
		if program.Routing.NodeID == node && program.Routing.NamespaceID == namespace {
			return publishedTrafficPlan{program.Routing.ManagedSources, func(p CompiledPacket) (PublishedTraffic, error) {
				e, err := explainOpenWrtPolicyProgram(hash, verified.Inputs, verified.IR, program, p)
				result := PublishedTraffic{Explanation: e}
				if e.Route != nil {
					result.EgressID, result.EgressInterface = e.Route.EgressID, e.Route.Egress
					if e.Route.Gateway.IsValid() {
						result.Gateway = e.Route.Gateway.String()
					}
					if e.Route.DNSSet != "" {
						result.Unavailable = "dns-membership-unobserved"
					}
				}
				return result, err
			}}, "", nil
		}
	case header.SchemaVersion == OPNsensePolicyReleaseSchema:
		verified, _, err := verifyOPNsensePolicyRelease(raw, tenant, hash)
		if err != nil {
			return plan, "", err
		}
		program := verified.NativePlans[0].Policy.Program
		if program.Model.NodeID == node && program.Model.NamespaceID == namespace {
			sources := make([]domain.LinuxForwardBlock, 0, len(program.Model.Sources))
			for _, source := range program.Model.Sources {
				sources = append(sources, domain.LinuxForwardBlock{SubjectID: source.SubjectID, Interface: source.Device, Source: source.Source})
			}
			return publishedTrafficPlan{sources, func(p CompiledPacket) (PublishedTraffic, error) {
				return explainPublishedPFPolicy(verified.Inputs, program, p)
			}}, "", nil
		}
	case header.SchemaVersion == RoleBindingReleaseSchema:
		verified, err := VerifyRoleBindingRelease(raw, tenant, resource, hash)
		if err != nil {
			return plan, "", err
		}
		ir := verified.IR
		if ir.Binding.Subject.NodeID == node && ir.Assignment.Interface.Scope.NamespaceID == namespace && ir.Binding.Managed {
			var sources []domain.LinuxForwardBlock
			for _, prefix := range ir.SourceFamilies {
				sources = append(sources, domain.LinuxForwardBlock{SubjectID: ir.Binding.Subject.SubjectID, Interface: ir.NativeInterface, Source: prefix})
			}
			return publishedTrafficPlan{sources, func(p CompiledPacket) (PublishedTraffic, error) {
				if !publishedDestination(&ir.AllowedScope, p.Flow.Destination) {
					return PublishedTraffic{}, ErrUnprovenIngress
				}
				return PublishedTraffic{Explanation: CompiledTrafficExplanation{Inputs: verified.Inputs, Default: true,
					Disposition: domain.ActionBlock, Reason: domain.ReasonBlocked}}, nil
			}}, "", nil
		}
	default:
		return plan, "unsupported-policy-version", nil
	}
	return plan, "source-not-managed", nil
}

func pfTraceSources(native OPNsenseNativePlan) []domain.LinuxForwardBlock {
	var sources []domain.LinuxForwardBlock
	for _, s := range native.ManagedIngress {
		sources = append(sources, domain.LinuxForwardBlock{SubjectID: s.SubjectID, Interface: s.Device, Source: netip.PrefixFrom(s.Source, s.Source.BitLen())})
	}
	return sources
}

func publishedDestination(scope *domain.LinuxBlockScope, destination netip.Addr) bool {
	contains := func(prefix netip.Prefix) bool { return prefix.Contains(destination) }
	return scope == nil || slices.ContainsFunc(scope.InternetDestinations, contains) &&
		!slices.ContainsFunc(scope.InternalDestinations, contains) && !slices.ContainsFunc(scope.ManagementDestinations, contains)
}

func explainPublishedPFPolicy(inputs domain.SnapshotManifest, program domain.OPNsensePolicyProgram, p CompiledPacket) (PublishedTraffic, error) {
	flow := p.Flow
	for i, rule := range program.Rules {
		if rule.SubjectID != p.SubjectID || rule.Device != p.Interface || !rule.Source.Contains(flow.Source) ||
			!slices.ContainsFunc(rule.Destinations, func(prefix netip.Prefix) bool { return prefix.Contains(flow.Destination) }) ||
			rule.Protocol != nil && *rule.Protocol != *flow.Protocol ||
			rule.Ports != nil && (flow.DestinationPort == nil || *flow.DestinationPort < rule.Ports.First || *flow.DestinationPort > rule.Ports.Last) {
			continue
		}
		if rule.DNSAlias != "" {
			return PublishedTraffic{Unavailable: "dns-membership-unobserved"}, nil
		}
		result := PublishedTraffic{Explanation: CompiledTrafficExplanation{Inputs: inputs, RuleID: rule.RuleID,
			Default: rule.RuleID == "", Disposition: rule.Action, Reason: domain.ReasonBlocked,
			NativePFRule: &CompiledPFRuleReference{UUID: rule.UUID, Position: uint32(i + 1)}}}
		if rule.Gateway != nil {
			result.Explanation.Reason = domain.ReasonRouted
			result.EgressID, result.EgressInterface = rule.EgressID, rule.Gateway.Device
			result.Gateway = rule.Gateway.NextHop.String()
		}
		return result, nil
	}
	return PublishedTraffic{}, ErrUnprovenIngress
}

func explainStagedPFPolicy(inputs domain.SnapshotManifest, pins []MeshPathPin, plan OPNsenseStagedPlan, packet CompiledPacket) (PublishedTraffic, error) {
	program := plan.Native.Policy.Program
	result, err := explainPublishedPFPolicy(inputs, program, packet)
	if err != nil || result.Explanation.Disposition != domain.ActionRoute {
		return result, err
	}
	for _, pin := range pins {
		if pin.Forward[0] == plan.Native.scope() && matchesPreparedPFSubject(program.Model.TenantID, plan.Native.scope(), pin, packet.SubjectID) &&
			pin.PreparedPFOrigin.RuleUUID == result.Explanation.NativePFRule.UUID {
			result.EgressID = pin.EgressID
			result.Explanation.NativePFReturn = &pin.PreparedPFOrigin.Return
			return result, nil
		}
	}
	return PublishedTraffic{}, ErrUnverifiedPath
}

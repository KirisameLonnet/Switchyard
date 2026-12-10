package compiler

import (
	"encoding/json"
	"errors"
	"net/netip"

	"switchyard/internal/domain"
)

var ErrUnprovenIngress = errors.New("no unique compiled ingress for the requested role and source")

type CompiledPacket struct {
	NodeID, NamespaceID, Interface, SubjectID string
	Flow                                      domain.Flow
}

type CompiledRuleReference struct {
	Hook      string `json:"hook"`
	Table     string `json:"table"`
	Chain     string `json:"chain"`
	RuleIndex int    `json:"ruleIndex"`
}

type CompiledPFRuleReference struct {
	UUID     string `json:"uuid"`
	Position uint32 `json:"position"`
}

type CompiledTrafficExplanation struct {
	PlanHash              string                      `json:"planHash"`
	Inputs                domain.SnapshotManifest     `json:"inputs"`
	SubjectID             string                      `json:"subjectId"`
	NodeID                string                      `json:"nodeId"`
	NamespaceID           string                      `json:"namespaceId"`
	Interface             string                      `json:"interface"`
	RuleID                string                      `json:"ruleId,omitempty"`
	Default               bool                        `json:"default"`
	Disposition           domain.ActionKind           `json:"disposition"`
	Reason                domain.DecisionReason       `json:"reason"`
	AddressSources        *domain.RuleAddressSources  `json:"addressSources,omitempty"`
	Route                 *domain.LinuxRouteSelection `json:"route,omitempty"`
	Path                  *domain.PathTraceResult     `json:"path,omitempty"`
	NativeRules           []CompiledRuleReference     `json:"nativeRules"`
	NativePFRule          *CompiledPFRuleReference    `json:"nativePfRule,omitempty"`
	NativePFReturn        *domain.OPNsenseReturnRoute `json:"nativePfReturn,omitempty"`
	OpenWrtRoute          *domain.OpenWrtRoutedPair   `json:"openWrtRoute,omitempty"`
	PlannedPFGateways     []OPNsensePlannedGateway    `json:"plannedPfGateways,omitempty"`
	DomainAttribution     string                      `json:"domainAttribution"`
	LinuxReturnAttachment *LinuxReturnAttachment      `json:"linuxReturnAttachment,omitempty"`
}

// ExplainCompiledTraffic verifies an independently supplied plan identity
// and explains treatment within that frozen artifact. Rule indices count the
// program's generated entries from one within a leased chain.
func ExplainCompiledTraffic(raw []byte, tenant, planHash string, packet CompiledPacket) (CompiledTrafficExplanation, error) {
	var empty CompiledTrafficExplanation
	flow := packet.Flow
	if len(raw) == 0 || len(raw) > maxPlanIRBytes || !validPlanID(tenant) || !validPathDigest(planHash) ||
		!validPlanID(packet.NodeID) || !validPlanID(packet.NamespaceID) || !validPlanID(packet.SubjectID) ||
		!validLinuxInterface(packet.Interface) || !validAddress(flow.Source) || !validAddress(flow.Destination) ||
		flow.Source.BitLen() != flow.Destination.BitLen() || flow.Protocol == nil ||
		hasPorts(*flow.Protocol) != (flow.DestinationPort != nil) {
		return empty, ErrInvalidPlan
	}
	var header struct {
		SchemaVersion string `json:"schemaVersion"`
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		return empty, ErrInvalidPlan
	}
	if header.SchemaVersion == "" {
		var plan LinuxBlockCompilation
		if !decodeCanonicalArtifact(raw, &plan) {
			return empty, ErrInvalidPlan
		}
		program, err := VerifyLinuxBlockProgram(tenant, packet.NodeID, packet.NamespaceID, planHash, plan)
		if err != nil {
			return empty, err
		}
		ingress, err := explainIngress(program.Drop, packet)
		if err != nil {
			return empty, err
		}
		output, err := explainPolicy(planHash, plan.Inputs, plan.IR, packet)
		if err != nil {
			return empty, err
		}
		output.NativeRules = []CompiledRuleReference{{"forward", program.Table, program.Chain, ingress + 1}}
		return output, nil
	}
	if header.SchemaVersion == OpenWrtBlockReleaseSchema {
		return explainOpenWrtBlockTraffic(raw, tenant, planHash, packet)
	}
	if header.SchemaVersion == OpenWrtRoutedReleaseSchema {
		return explainOpenWrtRoutedTraffic(raw, tenant, planHash, packet)
	}
	if header.SchemaVersion == MixedRoutePlanSchema {
		mixed, _, err := verifyMixedRouteArtifact(raw, tenant, planHash)
		if err != nil {
			return empty, err
		}
		for _, native := range mixed.Linux {
			if native.Program.NodeID == packet.NodeID && native.Program.NamespaceID == packet.NamespaceID {
				return explainRoutedTraffic(planHash, mixed.Inputs, mixed.IR.Policy, native, packet)
			}
		}
		for _, native := range mixed.OPNsense {
			if native.NodeID == packet.NodeID && native.NamespaceID == packet.NamespaceID {
				return explainOPNsenseTraffic(planHash, mixed.Inputs, mixed.IR.Policy, native, packet)
			}
		}
		return empty, ErrUnprovenIngress
	}
	if IsStagedRoutePlan(header.SchemaVersion) {
		return explainMixedV2Traffic(raw, tenant, planHash, packet)
	}
	plan, _, err := verifyLinuxHostRelease(raw, tenant, planHash)
	if err != nil {
		return empty, err
	}
	for _, native := range plan.NativePlans {
		if native.Program.NodeID == packet.NodeID && native.Program.NamespaceID == packet.NamespaceID {
			return explainRoutedTraffic(planHash, plan.Inputs, plan.IR, native, packet)
		}
	}
	return empty, ErrUnprovenIngress
}

func explainMixedV2Traffic(raw []byte, tenant, hash string, packet CompiledPacket) (CompiledTrafficExplanation, error) {
	var empty CompiledTrafficExplanation
	mixed, err := verifyMixedRouteArtifactV2(raw, tenant, hash)
	if err != nil {
		return empty, err
	}
	scope := RouteScope{packet.NodeID, packet.NamespaceID}
	for _, plan := range mixed.Linux {
		if plan.scope() == scope {
			native := plan.LinuxHostNativePlan
			native.Program = plan.EffectiveProgram()
			result, err := explainRoutedTraffic(hash, mixed.Inputs, mixed.IR.Policy, native, packet)
			if err == nil && result.Route != nil {
				if result.Route.DNSSet != "" {
					// The signed plan proves the bounded path, not live membership.
					result.Disposition = ""
					result.Reason = "dns-membership-unobserved"
					result.DomainAttribution = "membership-unobserved"
				}
				for _, attachment := range plan.ReturnAttachments {
					if compiledRouteContains(plan.Program.Routes[attachment.RouteIndex], packet, plan.Program) {
						result.LinuxReturnAttachment = &attachment
						break
					}
				}
			}
			return result, err
		}
	}
	for _, plan := range mixed.OPNsense {
		if plan.Native.scope() != scope {
			continue
		}
		if plan.Native.Policy != nil {
			result, err := explainStagedPFPolicy(mixed.Inputs, mixed.IR.Mesh, plan, packet)
			return result.Explanation, err
		}
		result, err := explainOPNsenseTraffic(hash, mixed.Inputs, mixed.IR.Policy, plan.Native, packet)
		if err != nil || result.NativePFRule == nil {
			return result, err
		}
		for _, path := range plan.ReturnPaths {
			if path.RuleUUID == result.NativePFRule.UUID {
				result.NativePFReturn = &path.Route
				return result, nil
			}
		}
		return empty, ErrInvalidPlan
	}
	for _, plan := range mixed.OpenWrt {
		if plan.scope() == scope {
			return explainOpenWrtPolicyProgram(hash, mixed.Inputs, mixed.IR.Policy, plan.Preparation.Candidate.Program, packet)
		}
	}
	return empty, ErrUnprovenIngress
}

func explainOpenWrtPolicyProgram(hash string, inputs domain.SnapshotManifest, ir domain.ResolvedPolicy,
	program domain.OpenWrtPolicyProgram, packet CompiledPacket,
) (CompiledTrafficExplanation, error) {
	if !publishedDestination(program.Scope, packet.Flow.Destination) {
		return CompiledTrafficExplanation{}, ErrUnprovenIngress
	}
	effective, err := OpenWrtEffectiveRouting(program)
	if err != nil {
		return CompiledTrafficExplanation{}, err
	}
	result, err := explainRoutedTraffic(hash, inputs, ir, LinuxHostNativePlan{Program: effective}, packet)
	// fw4 expands the scoped acceptance rules in a different order.
	result.NativeRules = nil
	return result, err
}

func explainOpenWrtBlockTraffic(raw []byte, tenant, planHash string, packet CompiledPacket) (CompiledTrafficExplanation, error) {
	var empty CompiledTrafficExplanation
	release, err := verifyOpenWrtBlockRelease(raw, tenant, planHash)
	if err != nil {
		return empty, err
	}
	for _, plan := range release.NativePlans {
		if plan.NodeID != packet.NodeID || plan.NamespaceID != packet.NamespaceID || plan.Program.Expected.L3Device != packet.Interface {
			continue
		}
		for i, prefix := range plan.Program.SourcePrefixes {
			if plan.Subjects[i] == packet.SubjectID && prefix.Contains(packet.Flow.Source) {
				result, err := explainPolicy(planHash, release.Inputs, release.IR, packet)
				if err != nil {
					return empty, err
				}
				result.NativeRules = []CompiledRuleReference{{"forward", "fw4", "swy_" + plan.Program.Lease.LeaseID, i + 1}}
				return result, nil
			}
		}
	}
	return empty, ErrUnprovenIngress
}

func explainIngress(sources []domain.LinuxForwardBlock, packet CompiledPacket) (int, error) {
	found := -1
	for i, source := range sources {
		if source.Interface == packet.Interface && source.Source.Contains(packet.Flow.Source) {
			if found != -1 || source.SubjectID != packet.SubjectID {
				return -1, ErrUnprovenIngress
			}
			found = i
		}
	}
	if found == -1 {
		return -1, ErrUnprovenIngress
	}
	return found, nil
}

func explainPolicy(hash string, inputs domain.SnapshotManifest, ir domain.ResolvedPolicy, packet CompiledPacket) (CompiledTrafficExplanation, error) {
	rules, err := orderedPolicyRules(ir.Policy)
	if err != nil {
		return CompiledTrafficExplanation{}, ErrInvalidPlan
	}
	action, rule, err := matchedPolicyAction(*ir.Policy.Default, rules, packet.Flow)
	if err != nil {
		return CompiledTrafficExplanation{}, err
	}
	result := CompiledTrafficExplanation{PlanHash: hash, Inputs: inputs, SubjectID: packet.SubjectID, RuleID: rule,
		NodeID: packet.NodeID, NamespaceID: packet.NamespaceID, Interface: packet.Interface,
		Default: rule == "", Disposition: domain.ActionBlock, Reason: domain.ReasonBlocked, DomainAttribution: "unknown"}
	if action.Kind == domain.ActionRoute {
		result.Reason = domain.ReasonUnavailable
	}
	for _, addresses := range ir.AddressSources {
		if addresses.RuleID == rule {
			result.AddressSources = &addresses
			break
		}
	}
	return result, nil
}

func explainRoutedTraffic(hash string, inputs domain.SnapshotManifest, ir domain.ResolvedPolicy, native LinuxHostNativePlan, packet CompiledPacket) (CompiledTrafficExplanation, error) {
	var empty CompiledTrafficExplanation
	program := native.Program
	ingress, err := explainIngress(program.ManagedSources, packet)
	if err != nil {
		return empty, err
	}
	bypass := 0
	if program.DevicePolicy != nil {
		rules, err := LinuxRoutedScopeRules(program)
		if err != nil {
			return empty, err
		}
		ingress = -1
		fallback := 0
		for _, rule := range rules {
			matches := rule.Source.Interface == packet.Interface && rule.Source.Source.Contains(packet.Flow.Source) &&
				(!rule.Destination.IsValid() || rule.Destination.Contains(packet.Flow.Destination))
			if rule.Return {
				bypass++
				if matches {
					return empty, ErrUnprovenIngress
				}
			} else {
				if ingress < 0 && matches {
					ingress = fallback
				}
				fallback++
			}
		}
		if ingress < 0 {
			return empty, ErrUnprovenIngress
		}
	}
	result, err := explainPolicy(hash, inputs, ir, packet)
	if err != nil {
		return empty, err
	}
	for i, route := range program.Routes {
		if !compiledRouteContains(route, packet, program) {
			continue
		}
		if result.Reason != domain.ReasonUnavailable || route.RuleID != result.RuleID {
			return empty, ErrInvalidPlan
		}
		result.Disposition, result.Reason = domain.ActionRoute, domain.ReasonRouted
		result.Route = &route
		if i < len(native.Paths) {
			result.Path = &native.Paths[i]
		}
		result.NativeRules = []CompiledRuleReference{
			{"prerouting", program.Prerouting.Table, program.Prerouting.Chain, i + 1},
			{"forward", program.Forwarding.Table, program.Forwarding.Chain, bypass + i + 1},
		}
		return result, nil
	}
	result.NativeRules = []CompiledRuleReference{{"forward", program.Forwarding.Table, program.Forwarding.Chain, bypass + len(program.Routes) + ingress + 1}}
	return result, nil
}

func explainOPNsenseTraffic(hash string, inputs domain.SnapshotManifest, ir domain.ResolvedPolicy, native OPNsenseNativePlan, packet CompiledPacket) (CompiledTrafficExplanation, error) {
	var empty CompiledTrafficExplanation
	found := false
	for _, ingress := range native.ManagedIngress {
		if ingress.Device != packet.Interface || ingress.Source != packet.Flow.Source {
			continue
		}
		if found || ingress.SubjectID != packet.SubjectID {
			return empty, ErrUnprovenIngress
		}
		found = true
	}
	if !found {
		return empty, ErrUnprovenIngress
	}
	result, err := explainPolicy(hash, inputs, ir, packet)
	if err != nil {
		return empty, err
	}
	result.NativeRules = []CompiledRuleReference{}
	flow := packet.Flow
	for _, route := range native.Routes {
		rule := route.Candidates[0].Evidence
		protocol := uint8(6)
		if rule.Rule.Protocol == "udp" {
			protocol = 17
		}
		if route.SubjectID != packet.SubjectID || rule.Rule.Device != packet.Interface || rule.Rule.Source != flow.Source ||
			rule.Rule.Destination != flow.Destination || *flow.Protocol != protocol || flow.DestinationPort == nil ||
			*flow.DestinationPort != rule.Rule.DestinationPort {
			continue
		}
		if result.Reason != domain.ReasonUnavailable || route.RuleID != result.RuleID {
			return empty, ErrInvalidPlan
		}
		result.Disposition, result.Reason = domain.ActionRoute, domain.ReasonRouted
		result.NativePFRule = &CompiledPFRuleReference{UUID: rule.Rule.UUID, Position: rule.PFRulePosition}
		result.PlannedPFGateways = route.Candidates
		return result, nil
	}
	if result.Reason == domain.ReasonUnavailable {
		return empty, ErrInvalidPlan
	}
	return result, nil
}

// compiledRouteContains matches one packet against a selection. A set-backed
// selection matches the installed set's member list, not a single range.
func compiledRouteContains(route domain.LinuxRouteSelection, packet CompiledPacket, program domain.LinuxRoutedProgram) bool {
	flow := packet.Flow
	destination := route.DestinationSet == "" && withinRouteRange(flow.Destination, route.Destination, route.LastDestination())
	if route.DestinationSet != "" {
		set, found := program.AddressSet(route.DestinationSet)
		destination = found && set.Contains(flow.Destination)
	}
	return route.Ingress == packet.Interface && route.SubjectID == packet.SubjectID &&
		withinRouteRange(flow.Source, route.Source, route.LastSource()) && destination &&
		(route.IPProtocol == nil || *route.IPProtocol == *flow.Protocol) &&
		(route.Transport == nil || (*flow.Protocol == route.Transport.Protocol && flow.DestinationPort != nil &&
			*flow.DestinationPort >= route.Transport.First && *flow.DestinationPort <= route.Transport.Last))
}

func withinRouteRange(address, first, last netip.Addr) bool {
	return address.BitLen() == first.BitLen() && address.Compare(first) >= 0 && address.Compare(last) <= 0
}

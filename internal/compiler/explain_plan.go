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

type CompiledTrafficExplanation struct {
	PlanHash          string                      `json:"planHash"`
	Inputs            domain.SnapshotManifest     `json:"inputs"`
	SubjectID         string                      `json:"subjectId"`
	NodeID            string                      `json:"nodeId"`
	NamespaceID       string                      `json:"namespaceId"`
	Interface         string                      `json:"interface"`
	RuleID            string                      `json:"ruleId,omitempty"`
	Default           bool                        `json:"default"`
	Disposition       domain.ActionKind           `json:"disposition"`
	Reason            domain.DecisionReason       `json:"reason"`
	AddressSources    *domain.RuleAddressSources  `json:"addressSources,omitempty"`
	Route             *domain.LinuxRouteSelection `json:"route,omitempty"`
	Path              *domain.PathTraceResult     `json:"path,omitempty"`
	NativeRules       []CompiledRuleReference     `json:"nativeRules"`
	DomainAttribution string                      `json:"domainAttribution"`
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
	plan, _, err := verifyLinuxHostRelease(raw, tenant, planHash)
	if err != nil {
		return empty, err
	}
	for _, native := range plan.NativePlans {
		if native.Program.NodeID == packet.NodeID && native.Program.NamespaceID == packet.NamespaceID {
			return explainRoutedTraffic(plan, native, packet)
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

func explainRoutedTraffic(plan LinuxHostCompilation, native LinuxHostNativePlan, packet CompiledPacket) (CompiledTrafficExplanation, error) {
	var empty CompiledTrafficExplanation
	program := native.Program
	ingress, err := explainIngress(program.ManagedSources, packet)
	if err != nil {
		return empty, err
	}
	result, err := explainPolicy(plan.PlanHash, plan.Inputs, plan.IR, packet)
	if err != nil {
		return empty, err
	}
	for i, route := range program.Routes {
		if !compiledRouteContains(route, packet) {
			continue
		}
		if result.Reason != domain.ReasonUnavailable || route.RuleID != result.RuleID {
			return empty, ErrInvalidPlan
		}
		result.Disposition, result.Reason = domain.ActionRoute, domain.ReasonRouted
		result.Route, result.Path = &route, &native.Paths[i]
		result.NativeRules = []CompiledRuleReference{
			{"prerouting", program.Prerouting.Table, program.Prerouting.Chain, i + 1},
			{"forward", program.Forwarding.Table, program.Forwarding.Chain, i + 1},
		}
		return result, nil
	}
	result.NativeRules = []CompiledRuleReference{{"forward", program.Forwarding.Table, program.Forwarding.Chain, len(program.Routes) + ingress + 1}}
	return result, nil
}

func compiledRouteContains(route domain.LinuxRouteSelection, packet CompiledPacket) bool {
	flow := packet.Flow
	return route.Ingress == packet.Interface && route.SubjectID == packet.SubjectID &&
		withinRouteRange(flow.Source, route.Source, route.LastSource()) &&
		withinRouteRange(flow.Destination, route.Destination, route.LastDestination()) &&
		(route.Transport == nil || (*flow.Protocol == route.Transport.Protocol && flow.DestinationPort != nil &&
			*flow.DestinationPort >= route.Transport.First && *flow.DestinationPort <= route.Transport.Last))
}

func withinRouteRange(address, first, last netip.Addr) bool {
	return address.BitLen() == first.BitLen() && address.Compare(first) >= 0 && address.Compare(last) <= 0
}

package compiler

import (
	"bytes"
	"fmt"
	"net/netip"
	"reflect"
	"strings"

	"switchyard/internal/domain"
)

// RenderOpenWrtPolicy lowers the shared, validated routing program to native
// fw4 definitions. There is no executable shell and no independent ruleset.
func RenderOpenWrtPolicy(p domain.OpenWrtPolicyProgram) ([]byte, error) {
	if err := ValidateOpenWrtPolicy(p); err != nil {
		return nil, err
	}
	program, err := OpenWrtEffectiveRouting(p)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if dns := p.DNS; dns != nil {
		var keys []domain.DNSAddressSetKey
		for _, group := range dns.DomainGroups() {
			for _, family := range []domain.PathAddressFamily{domain.PathIPv4, domain.PathIPv6} {
				keys = append(keys, domain.DNSAddressSetKey{Resolver: dns.Scope, Group: group.Version, Family: family})
			}
		}
		out.WriteString(OpenWrtDNSSetDefinitions(keys, dns.TimeoutSeconds))
	}
	if err := renderOpenWrtSelectors(&out, p); err != nil {
		return nil, err
	}
	if p.Local != nil {
		if parent, err := RenderOpenWrtLocalPolicyChain(*p.Local, p.Lease.LeaseID); err != nil {
			return nil, err
		} else {
			out.Write(parent)
		}
	}
	if marks, err := OpenWrtDNSClassMarks(p); err != nil {
		return nil, err
	} else if len(marks) != 0 {
		parent, err := RenderOpenWrtDNSClassChain(marks, p.Routing.Selectors, p.Lease.LeaseID)
		if err != nil {
			return nil, err
		}
		out.Write(parent)
	}
	chain := "swy_" + p.Lease.LeaseID
	for _, set := range program.AddressSets {
		kind := "ipv4_addr"
		if set.Family() == domain.PathIPv6 {
			kind = "ipv6_addr"
		}
		members := make([]string, 0, len(set.Prefixes))
		for _, prefix := range set.Prefixes {
			members = append(members, prefix.String())
		}
		fmt.Fprintf(&out, "set %s { type %s; flags interval; elements = { %s }\n}\n",
			set.Name, kind, strings.Join(members, ", "))
	}
	fmt.Fprintf(&out, "chain %s_cls {\n", chain)
	for i, rule := range OpenWrtPolicyScopeRules(p, true) {
		renderOpenWrtScopeRule(&out, rule, "return", fmt.Sprintf("switchyard:%s:bypass:%d", p.Lease.LeaseID, i))
	}
	for i, route := range program.Routes {
		if group, selected := SelectorOf(program, route); selected {
			fmt.Fprintf(&out, "\t%s goto %s comment %q\n", openWrtPolicyPacket(route, !orderedOpenWrtDNS(p)),
				LinuxSelectorGroupName(group.ID), fmt.Sprintf("switchyard:%s:class:%d", p.Lease.LeaseID, i))
			continue
		}
		fmt.Fprintf(&out, "\t%s meta mark set ((meta mark & %#x) | %#x) counter return comment %q\n",
			openWrtPolicyPacket(route, !orderedOpenWrtDNS(p)), ^route.Mask, route.Mark, fmt.Sprintf("switchyard:%s:class:%d", p.Lease.LeaseID, i))
	}
	out.WriteString("}\n")
	fmt.Fprintf(&out, "chain %s {\n", chain)
	for i, rule := range OpenWrtPolicyScopeRules(p, true) {
		renderOpenWrtScopeRule(&out, rule, "return", fmt.Sprintf("switchyard:%s:bypass:%d", p.Lease.LeaseID, i))
	}
	for i, route := range program.Routes {
		family := "ip"
		if route.Source.Is6() {
			family = "ip6"
		}
		if group, selected := SelectorOf(program, route); selected {
			for _, candidate := range group.Candidates {
				fmt.Fprintf(&out, "\t%s oifname %q meta mark & %#x == %#x ", openWrtPolicyPacket(route, true), candidate.Interface, candidate.Mask, candidate.Mark)
				if !route.DeviceRoute && candidate.Gateway.IsValid() {
					fmt.Fprintf(&out, "rt %s nexthop %s ", family, candidate.Gateway)
				} else if !route.DeviceRoute {
					zero := "0.0.0.0"
					if route.Source.Is6() {
						zero = "::"
					}
					fmt.Fprintf(&out, "%s daddr ^ rt %s nexthop == %s ", family, family, zero)
				}
				fmt.Fprintf(&out, "counter return comment %q\n", fmt.Sprintf("switchyard:%s:route:%d", p.Lease.LeaseID, i))
			}
			continue
		}
		fmt.Fprintf(&out, "\t%s oifname %q meta mark & %#x == %#x ", openWrtPolicyPacket(route, true), route.Egress, route.Mask, route.Mark)
		if route.DeviceRoute {
			// A point-to-point device has no gateway to compare. The native
			// lease proves that fact; oifname and mark guard each packet.
		} else if route.UsesDynamicNextHop() {
			zero := "0.0.0.0"
			if route.Source.Is6() {
				zero = "::"
			}
			fmt.Fprintf(&out, "%s daddr ^ rt %s nexthop == %s ", family, family, zero)
		} else {
			fmt.Fprintf(&out, "rt %s nexthop %s ", family, route.NativeNextHop())
		}
		fmt.Fprintf(&out, "counter return comment %q\n", fmt.Sprintf("switchyard:%s:route:%d", p.Lease.LeaseID, i))
	}
	for i, rule := range OpenWrtPolicyScopeRules(p, false) {
		renderOpenWrtScopeRule(&out, rule, "drop", fmt.Sprintf("switchyard:%s:unmatched:%d", p.Lease.LeaseID, i))
	}
	for i, key := range OpenWrtDNSGateGuards(p) {
		family := "ip"
		if key.Family == domain.PathIPv6 {
			family = "ip6"
		}
		name, _ := OpenWrtDNSSetIdentity(key)
		fmt.Fprintf(&out, "\t%s daddr @%s counter drop comment %q\n", family, name, fmt.Sprintf("switchyard:%s:dns-guard:%d", p.Lease.LeaseID, i))
	}
	out.WriteString("}\n")
	// A set-backed classification references a set declared in the same file,
	// so the fragment must stay within the fixed egress window even when the
	// member lists are large.
	if out.Len() > MaxOpenWrtFW4Fragment {
		return nil, ErrInvalidPlan
	}
	return out.Bytes(), nil
}

// renderOpenWrtSelectors writes every published group before the chains that
// reference them, so one fw4 reload installs all approved candidates.
func renderOpenWrtSelectors(out *bytes.Buffer, p domain.OpenWrtPolicyProgram) error {
	for _, group := range p.Routing.Selectors {
		text, err := LinuxSelectorText(group, "fw4")
		if err != nil {
			return err
		}
		out.Write(text)
		if out.Len() > MaxOpenWrtFW4Fragment {
			return ErrInvalidPlan
		}
	}
	return nil
}

func ValidateOpenWrtPolicy(p domain.OpenWrtPolicyProgram) error {
	chain := "swy_" + p.Lease.LeaseID
	if p.SchemaVersion != domain.OpenWrtPolicyProgramVersion || !p.Lease.Valid() || !p.Routing.GuardNextHop ||
		p.Routing.Forwarding.Table != "fw4" || p.Routing.Forwarding.Chain != chain ||
		p.Routing.Prerouting.Table != "fw4" || p.Routing.Prerouting.Chain != chain+"_cls" ||
		p.Routing.Forwarding.LeaseID != p.Lease.LeaseID || p.Routing.Prerouting.LeaseID != p.Lease.LeaseID+"_cls" {
		return ErrInvalidPlan
	}
	if len(p.Routing.UnavailableEgresses) != 0 || !LinuxSelectorValid(p.Routing) || !LocalPolicyMatchesRouting(p.Local, p.Routing) {
		return ErrInvalidPlan
	}
	if p.RemovalOf != "" {
		if !validPathDigest(p.RemovalOf) || !validPlanID(p.Routing.NodeID) || !validPlanID(p.Routing.NamespaceID) || !validPlanID(p.Routing.NFTVersion) ||
			!validRouteChain(p.Routing.Forwarding) || !validRouteChain(p.Routing.Prerouting) || p.Scope == nil || !p.Scope.Valid() ||
			len(p.Routing.ManagedSources) != 0 || len(p.Routing.Routes) != 0 || p.DNS != nil {
			return ErrInvalidPlan
		}
		return nil
	}
	if p.Scope != nil {
		if !p.Scope.Valid() {
			return ErrInvalidPlan
		}
		for _, route := range p.Routing.Routes {
			intervals := routeDestinationIntervals(p.Routing, route)
			if len(intervals) == 0 {
				return ErrInvalidPlan
			}
			for _, interval := range intervals {
				first, last := interval.First, interval.Last
				if !domain.PrefixesCoverAddressRange(p.Scope.InternetDestinations, first, last) {
					return ErrInvalidPlan
				}
				for _, excluded := range append(append([]netip.Prefix{}, p.Scope.InternalDestinations...), p.Scope.ManagementDestinations...) {
					if excluded.Addr().BitLen() == first.BitLen() && (excluded.Contains(first) || excluded.Contains(last) || excluded.Addr().Compare(first) >= 0 && excluded.Addr().Compare(last) <= 0) {
						return ErrInvalidPlan
					}
				}
			}
		}
	}
	if _, err := OpenWrtDNSClassMarks(p); err != nil {
		return err
	}
	// The existing compiler checks source ownership, disjoint policy classes,
	// address/port ranges, mark leases, next hops and WireGuard constraints.
	_, _, err := OpenWrtPolicyTransactions(p)
	return err
}

// OpenWrtPolicyTransactions returns the route expressions used to verify fw4
// readback. Only an ordered domain program permits overlapping static ranges.
func OpenWrtPolicyTransactions(p domain.OpenWrtPolicyProgram) (forwarding, classification []byte, err error) {
	program, err := OpenWrtEffectiveRouting(p)
	if err != nil {
		return nil, nil, err
	}
	return renderLinuxHostRouteNFT(program, orderedOpenWrtDNS(p))
}

func orderedOpenWrtDNS(p domain.OpenWrtPolicyProgram) bool {
	return p.DNS != nil && len(p.DNS.RuleOrder) > 0
}

type OpenWrtPolicyScopeRule struct {
	Interface           string
	Source, Destination netip.Prefix
}

func OpenWrtPolicyScopeRules(p domain.OpenWrtPolicyProgram, bypass bool) []OpenWrtPolicyScopeRule {
	var result []OpenWrtPolicyScopeRule
	for _, source := range p.Routing.ManagedSources {
		if p.Scope == nil {
			if !bypass {
				result = append(result, OpenWrtPolicyScopeRule{Interface: source.Interface, Source: source.Source})
			}
			continue
		}
		prefixes := p.Scope.InternetDestinations
		if bypass {
			prefixes = append(append([]netip.Prefix{}, p.Scope.InternalDestinations...), p.Scope.ManagementDestinations...)
		}
		for _, destination := range prefixes {
			if destination.Addr().BitLen() == source.Source.Addr().BitLen() {
				result = append(result, OpenWrtPolicyScopeRule{source.Interface, source.Source, destination})
			}
		}
	}
	return result
}

func renderOpenWrtScopeRule(out *bytes.Buffer, rule OpenWrtPolicyScopeRule, verdict, comment string) {
	family := "ip"
	if rule.Source.Addr().Is6() {
		family = "ip6"
	}
	fmt.Fprintf(out, "\tiifname %q %s saddr %s ", rule.Interface, family, rule.Source)
	if rule.Destination.IsValid() && rule.Destination.Bits() > 0 {
		fmt.Fprintf(out, "%s daddr %s ", family, rule.Destination)
	}
	fmt.Fprintf(out, "counter %s comment %q\n", verdict, comment)
}

func OpenWrtPolicyScopeExpressions(rule OpenWrtPolicyScopeRule) []map[string]any {
	prefix := func(p netip.Prefix) any {
		if p.Bits() == p.Addr().BitLen() {
			return p.Addr().String()
		}
		return map[string]any{"prefix": map[string]any{"addr": p.Addr().String(), "len": float64(p.Bits())}}
	}
	expressions := []map[string]any{routeMatch("==", map[string]any{"meta": map[string]any{"key": "iifname"}}, rule.Interface), routeMatch("==", map[string]any{"payload": map[string]any{"protocol": map[bool]string{true: "ip6", false: "ip"}[rule.Source.Addr().Is6()], "field": "saddr"}}, prefix(rule.Source))}
	if rule.Destination.IsValid() && rule.Destination.Bits() > 0 {
		expressions = append(expressions, routeMatch("==", map[string]any{"payload": map[string]any{"protocol": map[bool]string{true: "ip6", false: "ip"}[rule.Destination.Addr().Is6()], "field": "daddr"}}, prefix(rule.Destination)))
	}
	return expressions
}

func openWrtPolicyPacket(route domain.LinuxRouteSelection, checkLength bool) string {
	family := "ip"
	if route.Source.Is6() {
		family = "ip6"
	}
	address := func(first, last netip.Addr) string {
		if last.IsValid() {
			return first.String() + "-" + last.String()
		}
		return first.String()
	}
	destination := address(route.Destination, route.DestinationLast)
	if route.DestinationSet != "" {
		destination = "@" + route.DestinationSet
	}
	parts := []string{fmt.Sprintf("iifname %q", route.Ingress), family + " saddr " + address(route.Source, route.SourceLast),
		family + " daddr " + destination}
	if checkLength {
		parts = append(parts, fmt.Sprintf("meta length <= %d", route.MaxPacketBytes))
	}
	if route.DNSSet != "" {
		parts = append(parts, family+" daddr @"+route.DNSSet)
	}
	if transport := route.Transport; transport != nil {
		ports := fmt.Sprint(transport.First)
		if transport.First != transport.Last {
			ports += fmt.Sprintf("-%d", transport.Last)
		}
		parts = append(parts, linuxTransportProtocolName(transport.Protocol)+" dport "+ports)
	}
	if route.IPProtocol != nil {
		parts = append(parts, fmt.Sprintf("meta l4proto %d", *route.IPProtocol))
	}
	return strings.Join(parts, " ")
}

// LocalPolicyMatchesRouting proves every local selector group is exactly one of
// the routed program's published groups, so a single element switch moves both
// the forwarded and the local direction and the two can never disagree.
func LocalPolicyMatchesRouting(local *domain.LinuxLocalPolicy, routing domain.LinuxRoutedProgram) bool {
	if local == nil {
		return true
	}
	if local.ProbeMark == 0 || len(local.Classes) > maxLocalPolicyClasses || len(local.Routes) == 0 {
		return false
	}
	for _, group := range local.Selectors {
		published, ok := LinuxSelectorGroupOf(routing, group.ID)
		if !ok || !reflect.DeepEqual(published, group) {
			return false
		}
	}
	for _, route := range local.Routes {
		if route.SelectorID == "" {
			if !LocalFixedRouteMatchesRouting(route, routing) {
				return false
			}
			continue
		}
		if _, ok := LinuxSelectorGroupOf(routing, route.SelectorID); !ok {
			return false
		}
	}
	return true
}

// LocalFixedRouteMatchesRouting proves a fixed local route marks exactly one
// egress the routing program publishes, with the same mark, mask and table.
// A fixed class never invents an egress the activation does not carry.
func LocalFixedRouteMatchesRouting(route domain.LinuxLocalRoute, routing domain.LinuxRoutedProgram) bool {
	if route.SelectorID != "" || route.Mark == 0 || route.Mask == 0 || route.Table == 0 {
		return false
	}
	for _, group := range routing.Selectors {
		for _, candidate := range group.Candidates {
			if candidate.EgressID == route.EgressID && candidate.LeaseID == route.EgressLeaseID &&
				candidate.Mark == route.Mark && candidate.Mask == route.Mask && candidate.Table == route.Table {
				return true
			}
		}
	}
	return false
}

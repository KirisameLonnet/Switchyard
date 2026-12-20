package compiler

import (
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"

	"switchyard/internal/domain"
)

// RenderLinuxHostRouteNFT returns a protecting forward transaction and a
// separate prerouting transaction. The forward protection must be confirmed
// before the classification may reference the selected table.
func RenderLinuxHostRouteNFT(program domain.LinuxRoutedProgram) (forwarding, prerouting []byte, err error) {
	return renderLinuxHostRouteNFT(program, false)
}

func renderLinuxHostRouteNFT(program domain.LinuxRoutedProgram, orderedDNS bool) (forwarding, prerouting []byte, err error) {
	if !validRouteChain(program.Forwarding) || !validRouteChain(program.Prerouting) ||
		program.Forwarding == program.Prerouting ||
		(program.Forwarding.Table == program.Prerouting.Table && program.Forwarding.Chain == program.Prerouting.Chain) ||
		len(program.ManagedSources) > maxHostRoutePairs || len(program.Routes) > maxHostRoutePairs ||
		!validRoutedAddressSets(program) {
		return nil, nil, CompileDiagnostic{Code: "ownership-conflict", Field: "capabilities.nodes", Details: "two distinct leased chains with base digests are required"}
	}
	if !validRoutedUnavailable(program) {
		return nil, nil, CompileDiagnostic{Code: "unsupported-capability", Field: "routes", Details: "invalid unavailable egress proof"}
	}
	if !LinuxSelectorValid(program) {
		return nil, nil, CompileDiagnostic{Code: "unsupported-capability", Field: "selectors", Details: "invalid Linux policy selector"}
	}
	scopeRules, err := LinuxRoutedScopeRules(program)
	if err != nil {
		return nil, nil, CompileDiagnostic{Code: "unsupported-capability", Field: "routes", Details: "invalid Linux managed destination scope"}
	}
	pre := []any{flushRouteChain(program.Prerouting)}
	forward := []any{flushRouteChain(program.Forwarding)}
	for _, rule := range scopeRules {
		if rule.Return {
			forward = append(forward, addRouteRule(program.Forwarding, routedScopeExpressions(rule)))
		}
	}
	managed := make(map[string][]domain.LinuxForwardBlock)
	for _, source := range program.ManagedSources {
		if !validPlanID(source.SubjectID) || !supportedRoutedSource(source.Source, LinuxSourceRangePlanSchema) || !validLinuxInterface(source.Interface) ||
			slices.ContainsFunc(managed[source.Interface], func(other domain.LinuxForwardBlock) bool { return other.Source == source.Source }) {
			return nil, nil, CompileDiagnostic{Code: "ambiguous-identity", Field: "inventory.ingress.sources", Details: "invalid or repeated managed source in forward protection"}
		}
		managed[source.Interface] = append(managed[source.Interface], source)
	}
	seen := make(map[[2]string][]routedRouteCoverage)
	for _, route := range program.Routes {
		key := [2]string{route.Ingress, ""}
		if orderedDNS {
			key[1] = route.RuleID
			if route.DNSSet == "" {
				return nil, nil, ErrInvalidPlan
			}
		}
		if !validRouteSelection(route, program.Prerouting.Table) || !managedRouteSource(managed[route.Ingress], route) ||
			!route.Ordered && routeOverlaps(seen[key], route, program) ||
			(route.SourceLast.IsValid() || route.DestinationLast.IsValid() || route.DestinationSet != "" || route.WireGuard != nil || route.DeviceRoute || route.DNSSet != "") && !program.GuardNextHop ||
			(route.DNSSet != "" || route.DestinationSet != "") && program.Prerouting.Table != program.Forwarding.Table {
			return nil, nil, CompileDiagnostic{Code: "unsupported-capability", Field: "routes", Details: "invalid Linux route selection"}
		}
		if !route.Ordered {
			seen[key] = append(seen[key], routedRouteCoverage{route: route, intervals: routeDestinationIntervals(program, route)})
		}
		payload := routePacketSelectors(route)
		if group, selected := SelectorOf(program, route); selected {
			if candidate, ok := group.CandidateOf(group.Initial); !ok || candidate.EgressID != route.EgressID {
				return nil, nil, CompileDiagnostic{Code: "unsupported-capability", Field: "selectors", Details: "route no longer follows its selector's initial candidate"}
			}
			// The group decides the mark and the packet leaves this chain from
			// the selected candidate, so a later rule can never reclassify it.
			pre = append(pre, addRouteRule(program.Prerouting, append(payload,
				map[string]any{"goto": map[string]any{"target": LinuxSelectorGroupName(group.ID)}})))
			for _, candidate := range group.Candidates {
				guard := append(routePacketMatches(route),
					routeMatch("==", routeMeta("oifname"), candidate.Interface),
					routeMatch("==", routeBinary("&", routeMeta("mark"), candidate.Mask), candidate.Mark))
				if !candidate.DeviceRoute {
					if guardNextHopExpr := routeGuardNextHop(program, route, candidate.Gateway, candidate.WireGuard != nil); guardNextHopExpr != nil {
						guard = append(guard, guardNextHopExpr)
					}
				}
				forward = append(forward, addRouteRule(program.Forwarding, append(guard, map[string]any{"return": nil})))
			}
			continue
		}
		mark := routeMeta("mark")
		masked := routeBinary("&", mark, route.Mask)
		newMark := routeBinary("|", routeBinary("&", mark, ^route.Mask), route.Mark)
		pre = append(pre, addRouteRule(program.Prerouting, append(payload,
			map[string]any{"mangle": map[string]any{"key": mark, "value": newMark}},
			map[string]any{"return": nil},
		)))
		guard := append(routePacketMatches(route),
			routeMatch("==", routeMeta("oifname"), route.Egress),
			routeMatch("==", masked, route.Mark),
		)
		if nextHopExpr := routeGuardNextHop(program, route, route.NativeNextHop(), route.UsesDynamicNextHop()); nextHopExpr != nil {
			guard = append(guard, nextHopExpr)
		}
		forward = append(forward, addRouteRule(program.Forwarding, append(guard, map[string]any{"return": nil})))
	}
	for _, rule := range scopeRules {
		if !rule.Return {
			forward = append(forward, addRouteRule(program.Forwarding, routedScopeExpressions(rule)))
		}
	}
	forwardBytes, err := json.Marshal(map[string]any{"nftables": forward})
	if err != nil {
		return nil, nil, err
	}
	preBytes, err := json.Marshal(map[string]any{"nftables": pre})
	if err != nil {
		return nil, nil, err
	}
	return forwardBytes, preBytes, nil
}

func routedScopeExpressions(rule LinuxBlockRule) []any {
	prefixMatch := func(prefix netip.Prefix, field string) any {
		address := prefix.Addr()
		var match any = address.String()
		if prefix.Bits() != address.BitLen() {
			match = map[string]any{"prefix": map[string]any{"addr": address.String(), "len": prefix.Bits()}}
		}
		return routeMatch("==", routePayload(address, field), match)
	}
	expressions := []any{
		routeMatch("==", routeMeta("iifname"), rule.Source.Interface),
		prefixMatch(rule.Source.Source, "saddr"),
	}
	if rule.Destination.IsValid() && rule.Destination.Bits() != 0 {
		expressions = append(expressions, prefixMatch(rule.Destination, "daddr"))
	}
	verdict := "drop"
	if rule.Return {
		verdict = "return"
	}
	return append(expressions, map[string]any{verdict: nil})
}

func validRoutedUnavailable(program domain.LinuxRoutedProgram) bool {
	if len(program.UnavailableEgresses) > domain.MaxLinuxRoutedEgresses || len(program.UnavailableEgresses) != 0 && !program.GuardNextHop {
		return false
	}
	for i, egress := range program.UnavailableEgresses {
		if !validPlanID(egress.EgressID) || !validPlanID(egress.LeaseID) || !validLinuxInterface(egress.Interface) ||
			!validUnavailableNextHop(egress) ||
			!validHostRouteSlots(egress.Mark, egress.Mask, egress.Table, egress.LookupPriority, egress.TerminalPriority) {
			return false
		}
		for _, previous := range program.UnavailableEgresses[:i] {
			if egress.FamilyBits() == previous.FamilyBits() && (egress.EgressID == previous.EgressID || egress.Table == previous.Table) {
				return false
			}
		}
		for _, route := range program.Routes {
			if egress.FamilyBits() == route.Source.BitLen() && (egress.EgressID == route.EgressID || egress.Table == route.Table) {
				return false
			}
		}
	}
	return true
}

func validUnavailableNextHop(egress domain.LinuxUnavailableEgress) bool {
	if egress.WireGuard == nil {
		return egress.Family == "" && validAddress(egress.Gateway) && egress.Gateway.IsGlobalUnicast()
	}
	return !egress.Gateway.IsValid() && egress.FamilyBits() != 0 &&
		egress.WireGuard.Interface == egress.Interface && egress.WireGuard.Valid()
}

func validRouteChain(chain domain.LinuxRouteChain) bool {
	return validNFTName(chain.Table) && validNFTName(chain.Chain) && validPlanID(chain.LeaseID) && validPathDigest(chain.BaseDigest)
}

func validRouteSelection(route domain.LinuxRouteSelection, table string) bool {
	if route.DestinationSet != "" {
		if route.Destination.IsValid() || route.DestinationLast.IsValid() || route.AddressIntervals ||
			route.WireGuard != nil || route.WireGuardPrefix.IsValid() || route.DNSSet != "" ||
			!validRoutedAddressSetName(route.DestinationSet) {
			return false
		}
	} else if !validAddress(route.Destination) || !route.Destination.IsGlobalUnicast() || route.Destination.BitLen() != route.Source.BitLen() {
		return false
	}
	if last := route.SourceLast; last.IsValid() && (!route.AddressIntervals && route.Transport == nil && route.DestinationSet == "" || last == route.Source ||
		!domain.ValidLinuxUnicastRange(route.Source, last)) {
		return false
	}
	if last := route.DestinationLast; last.IsValid() && (!route.AddressIntervals && route.Transport == nil || last == route.Destination ||
		!domain.ValidLinuxUnicastRange(route.Destination, last)) {
		return false
	}
	minimum := uint32(20)
	if route.Source.Is6() {
		minimum = 1280
	}
	return validPlanID(route.SubjectID) && validPlanID(route.RuleID) && validPlanID(route.EgressID) && validPlanID(route.EgressLeaseID) &&
		validLinuxInterface(route.Ingress) && validLinuxInterface(route.Egress) && route.Ingress != route.Egress &&
		validAddress(route.Source) && route.Source.IsGlobalUnicast() &&
		validRouteNextHop(route) && validRoutedDNSSet(route, table) &&
		validHostRouteSlots(route.Mark, route.Mask, route.Table, route.LookupPriority, route.TerminalPriority) &&
		route.MaxPacketBytes >= minimum && route.MaxPacketBytes <= 65535 &&
		(route.Transport == nil || route.IPProtocol == nil && linuxTransportProtocolName(route.Transport.Protocol) != "" && route.Transport.First <= route.Transport.Last)
}

// validRoutedAddressSets checks the program's owned sets and every reference
// to them. Members are canonical, single-family and within the product budget.
func validRoutedAddressSets(program domain.LinuxRoutedProgram) bool {
	if len(program.AddressSets) == 0 {
		return !slices.ContainsFunc(program.Routes, func(route domain.LinuxRouteSelection) bool { return route.DestinationSet != "" })
	}
	total := 0
	names := make(map[string]bool, len(program.AddressSets))
	for _, set := range program.AddressSets {
		if !validRoutedAddressSetName(set.Name) || names[set.Name] || len(set.Prefixes) == 0 {
			return false
		}
		names[set.Name] = true
		bits := set.Prefixes[0].Addr().BitLen()
		total += len(set.Prefixes)
		if total > MaxRoutedAddressSetPrefixes {
			return false
		}
		for i, prefix := range set.Prefixes {
			if !prefix.IsValid() || prefix != prefix.Masked() || !validAddress(prefix.Addr()) || prefix.Addr().BitLen() != bits {
				return false
			}
			if i == 0 {
				continue
			}
			previous := set.Prefixes[i-1]
			// A sorted member list must not repeat or nest one member in
			// another, and two buddy prefixes must collapse into one canonical
			// prefix. Adjacent non-buddy prefixes (for example the minimal
			// prefix cover of a contiguous range after excluding a subnet) are
			// preserved.
			if previous.Compare(prefix) >= 0 || previous.Contains(prefix.Addr()) || prefix.Contains(previous.Addr()) ||
				prefixesCollapse(previous, prefix) {
				return false
			}
		}
	}
	for _, route := range program.Routes {
		if route.DestinationSet == "" {
			continue
		}
		set, found := program.AddressSet(route.DestinationSet)
		if !found || set.Family() != domain.PathAddressFamily(nativeEgressFamily(route.Source)) {
			return false
		}
	}
	return true
}

func prefixesCollapse(previous, next netip.Prefix) bool {
	return previous.Bits() == next.Bits() && previous.Bits() > 0 &&
		domain.LastPrefixAddress(previous).Next() == next.Addr() &&
		netip.PrefixFrom(previous.Addr(), previous.Bits()-1).Masked().Contains(next.Addr())
}

// validRoutedAddressSetName accepts the content-addressed names the compiler
// derives. A program never references a set it did not name itself.
func ValidRoutedAddressSetName(name string) bool { return validRoutedAddressSetName(name) }

func validRoutedAddressSetName(name string) bool {
	digest, found := strings.CutPrefix(name, routedAddressSetNamePrefix)
	if !found || len(digest) != 16 || strings.ToLower(digest) != digest {
		return false
	}
	_, err := hex.DecodeString(digest)
	return err == nil
}

func validRoutedDNSSet(route domain.LinuxRouteSelection, table string) bool {
	if route.DNSSet == "" {
		return true
	}
	prefix := "sy_dns4_"
	if route.Destination.Is6() {
		prefix = "sy_dns6_"
	}
	digest, found := strings.CutPrefix(route.DNSSet, prefix)
	if !found && table == "fw4" {
		digest, found = strings.CutPrefix(route.DNSSet, "sy_dns_")
	}
	decoded, err := hex.DecodeString(digest)
	return found && err == nil && len(decoded) == 12 && hex.EncodeToString(decoded) == digest
}

func validRouteNextHop(route domain.LinuxRouteSelection) bool {
	if route.DeviceRoute {
		return route.WireGuard == nil && !route.WireGuardPrefix.IsValid() && !route.Gateway.IsValid()
	}
	if route.WireGuard == nil {
		return !route.WireGuardPrefix.IsValid() && validAddress(route.Gateway) && route.Gateway.IsGlobalUnicast() && route.Gateway.BitLen() == route.Source.BitLen()
	}
	t := route.WireGuard
	bounded := route.SourceLast.IsValid() || route.DestinationLast.IsValid()
	prefix := route.WireGuardPrefix
	return !route.Gateway.IsValid() && bounded == prefix.IsValid() &&
		(!bounded || prefix == prefix.Masked() && prefix.Contains(route.Destination) && prefix.Contains(route.LastDestination())) &&
		t.Valid() && t.Local.Interface == route.Egress && validLinuxInterface(t.Remote.Interface) &&
		route.MaxPacketBytes <= min(t.Local.MTU, t.Remote.MTU) &&
		domain.PrefixesCoverAddressRange(t.Local.AllowedIPs, route.Destination, route.LastDestination()) &&
		domain.PrefixesCoverAddressRange(t.Remote.AllowedIPs, route.Source, route.LastSource())
}

func managedRouteSource(sources []domain.LinuxForwardBlock, route domain.LinuxRouteSelection) bool {
	return slices.ContainsFunc(sources, func(source domain.LinuxForwardBlock) bool {
		return source.SubjectID == route.SubjectID && source.Source.Contains(route.Source) && source.Source.Contains(route.LastSource())
	})
}

func routeAddressMatch(first, last netip.Addr, field string) map[string]any {
	var address any = first.String()
	if last.IsValid() {
		address = map[string]any{"range": []string{first.String(), last.String()}}
	}
	return routeMatch("==", routePayload(first, field), address)
}

func routePacketMatches(route domain.LinuxRouteSelection) []any {
	return routePacketSelectors(route)
}

func routePacketSelectors(route domain.LinuxRouteSelection) []any {
	expressions := []any{
		routeMatch("==", routeMeta("iifname"), route.Ingress),
		routeAddressMatch(route.Source, route.SourceLast, "saddr"),
	}
	if route.DestinationSet != "" {
		expressions = append(expressions, routeMatch("==", routePayload(route.Source, "daddr"), "@"+route.DestinationSet))
	} else {
		expressions = append(expressions, routeAddressMatch(route.Destination, route.DestinationLast, "daddr"))
	}
	if route.DNSSet != "" {
		expressions = append(expressions, routeMatch("==", routePayload(route.Destination, "daddr"), "@"+route.DNSSet))
	}
	if route.Transport != nil {
		transport := route.Transport
		protocol := linuxTransportProtocolName(transport.Protocol)
		// libnftables binds a named transport payload to its protocol and
		// elides the resulting dependency from native JSON readback.
		payload := map[string]any{"payload": map[string]string{"protocol": protocol, "field": "dport"}}
		if transport.First == transport.Last {
			expressions = append(expressions, routeMatch("==", payload, transport.First))
		} else {
			expressions = append(expressions, routeMatch("==", payload, map[string]any{"range": []uint16{transport.First, transport.Last}}))
		}
	}
	if route.IPProtocol != nil {
		expressions = append(expressions, routeMatch("==", routeMeta("l4proto"), *route.IPProtocol))
	}
	return expressions
}

func linuxTransportProtocolName(protocol uint8) string {
	switch protocol {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	default:
		return ""
	}
}

// routedRouteCoverage is one accepted selection and the destination
// intervals its installed rule matches.
type routedRouteCoverage struct {
	route     domain.LinuxRouteSelection
	intervals []domain.LinuxAddressInterval
}

func routeOverlaps(previous []routedRouteCoverage, route domain.LinuxRouteSelection, program domain.LinuxRoutedProgram) bool {
	selection := route.Transport
	current := routeDestinationIntervals(program, route)
	for _, other := range previous {
		if other.route.Source.BitLen() != route.Source.BitLen() || other.route.Source.Compare(route.LastSource()) > 0 ||
			route.Source.Compare(other.route.LastSource()) > 0 || !addressIntervalsOverlap(other.intervals, current) {
			continue
		}
		transport := other.route.Transport
		if other.route.IPProtocol != nil || route.IPProtocol != nil {
			protocol := func(route domain.LinuxRouteSelection) (uint8, bool) {
				if route.IPProtocol != nil {
					return *route.IPProtocol, true
				}
				if route.Transport != nil {
					return route.Transport.Protocol, true
				}
				return 0, false
			}
			a, aKnown := protocol(other.route)
			b, bKnown := protocol(route)
			if aKnown && bKnown && a != b {
				continue
			}
		}
		if transport == nil || selection == nil || transport.Protocol == selection.Protocol &&
			transport.First <= selection.Last && selection.First <= transport.Last {
			return true
		}
	}
	return false
}

// routeDestinationIntervals is the exact destination coverage of a selection.
func routeDestinationIntervals(program domain.LinuxRoutedProgram, route domain.LinuxRouteSelection) []domain.LinuxAddressInterval {
	if route.DestinationSet == "" {
		return []domain.LinuxAddressInterval{{First: route.Destination, Last: route.LastDestination()}}
	}
	set, found := program.AddressSet(route.DestinationSet)
	if !found {
		return nil
	}
	return routedAddressSetCoverage(set)
}

func addressIntervalsOverlap(a, b []domain.LinuxAddressInterval) bool {
	for i, j := 0, 0; i < len(a) && j < len(b); {
		if a[i].Last.Compare(b[j].First) < 0 {
			i++
			continue
		}
		if b[j].Last.Compare(a[i].First) < 0 {
			j++
			continue
		}
		return true
	}
	return false
}

func routeMeta(key string) map[string]any {
	return map[string]any{"meta": map[string]string{"key": key}}
}

func routePayload(address netip.Addr, field string) map[string]any {
	protocol := "ip6"
	if address.Is4() {
		protocol = "ip"
	}
	return map[string]any{"payload": map[string]string{"protocol": protocol, "field": field}}
}

func routeMatch(op string, left, right any) map[string]any {
	return map[string]any{"match": map[string]any{"op": op, "left": left, "right": right}}
}

func routeBinary(op string, left, right any) map[string]any {
	return map[string]any{op: []any{left, right}}
}

func flushRouteChain(chain domain.LinuxRouteChain) map[string]any {
	return map[string]any{"flush": map[string]any{"chain": map[string]string{
		"family": "inet", "table": chain.Table, "name": chain.Chain,
	}}}
}

func addRouteRule(chain domain.LinuxRouteChain, expressions []any) map[string]any {
	return map[string]any{"add": map[string]any{"rule": map[string]any{
		"family": "inet", "table": chain.Table, "chain": chain.Chain, "expr": expressions,
	}}}
}

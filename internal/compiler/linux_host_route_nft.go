package compiler

import (
	"encoding/json"
	"net/netip"

	"switchyard/internal/domain"
)

// RenderLinuxHostRouteNFT returns a protecting forward transaction and a
// separate prerouting transaction. The forward protection must be confirmed
// before the classification may reference the selected table.
func RenderLinuxHostRouteNFT(program domain.LinuxRoutedProgram) (forwarding, prerouting []byte, err error) {
	if !validRouteChain(program.Forwarding) || !validRouteChain(program.Prerouting) ||
		program.Forwarding == program.Prerouting ||
		(program.Forwarding.Table == program.Prerouting.Table && program.Forwarding.Chain == program.Prerouting.Chain) ||
		len(program.ManagedSources) == 0 || len(program.ManagedSources) > maxHostRoutePairs || len(program.Routes) > maxHostRoutePairs {
		return nil, nil, CompileDiagnostic{Code: "ownership-conflict", Field: "capabilities.nodes", Details: "two distinct leased chains with base digests are required"}
	}
	pre := []any{flushRouteChain(program.Prerouting)}
	forward := []any{flushRouteChain(program.Forwarding)}
	type sourceKey struct {
		iif     string
		address netip.Addr
	}
	managed := make(map[sourceKey]string, len(program.ManagedSources))
	for _, source := range program.ManagedSources {
		key := sourceKey{source.Interface, source.Source.Addr()}
		if !validPlanID(source.SubjectID) || !routeHost(source.Source) || !validLinuxInterface(source.Interface) || managed[key] != "" {
			return nil, nil, CompileDiagnostic{Code: "ambiguous-identity", Field: "inventory.ingress.sources", Details: "invalid or repeated managed host in forward protection"}
		}
		managed[key] = source.SubjectID
	}
	type routeKey struct {
		source      sourceKey
		destination netip.Addr
	}
	seen := make(map[routeKey]bool, len(program.Routes))
	for _, route := range program.Routes {
		key := routeKey{sourceKey{route.Ingress, route.Source}, route.Destination}
		if !validRouteSelection(route) || managed[key.source] != route.SubjectID || seen[key] {
			return nil, nil, CompileDiagnostic{Code: "unsupported-capability", Field: "routes", Details: "invalid Linux route selection"}
		}
		seen[key] = true
		payload := routePacketMatches(route)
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
		if program.GuardNextHop {
			family := "ip"
			if route.Gateway.Is6() {
				family = "ip6"
			}
			guard = append(guard, routeMatch("==", map[string]any{"rt": map[string]string{"key": "nexthop", "family": family}}, route.Gateway.String()))
		}
		forward = append(forward, addRouteRule(program.Forwarding, append(guard, map[string]any{"return": nil})))
	}
	for _, source := range program.ManagedSources {
		forward = append(forward, addRouteRule(program.Forwarding, []any{
			routeMatch("==", routeMeta("iifname"), source.Interface),
			routeMatch("==", routePayload(source.Source.Addr(), "saddr"), source.Source.Addr().String()),
			map[string]any{"drop": nil},
		}))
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

func validRouteChain(chain domain.LinuxRouteChain) bool {
	return validNFTName(chain.Table) && validNFTName(chain.Chain) && validPlanID(chain.LeaseID) && validPathDigest(chain.BaseDigest)
}

func validRouteSelection(route domain.LinuxRouteSelection) bool {
	minimum := uint32(20)
	if route.Source.Is6() {
		minimum = 1280
	}
	return validPlanID(route.SubjectID) && validPlanID(route.RuleID) && validPlanID(route.EgressID) && validPlanID(route.EgressLeaseID) &&
		validLinuxInterface(route.Ingress) && validLinuxInterface(route.Egress) && route.Ingress != route.Egress &&
		validAddress(route.Source) && route.Source.IsGlobalUnicast() &&
		validAddress(route.Destination) && route.Destination.IsGlobalUnicast() && route.Destination.BitLen() == route.Source.BitLen() &&
		validAddress(route.Gateway) && route.Gateway.IsGlobalUnicast() && route.Gateway.BitLen() == route.Source.BitLen() &&
		validHostRouteSlots(route.Mark, route.Mask, route.Table, route.LookupPriority, route.TerminalPriority) &&
		route.MaxPacketBytes >= minimum && route.MaxPacketBytes <= 65535
}

func routePacketMatches(route domain.LinuxRouteSelection) []any {
	return []any{
		routeMatch("==", routeMeta("iifname"), route.Ingress),
		routeMatch("==", routePayload(route.Source, "saddr"), route.Source.String()),
		routeMatch("==", routePayload(route.Destination, "daddr"), route.Destination.String()),
		routeMatch("<=", routeMeta("length"), route.MaxPacketBytes),
	}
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

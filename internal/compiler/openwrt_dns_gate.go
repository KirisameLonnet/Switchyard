package compiler

import (
	"net/netip"
	"slices"

	"switchyard/internal/domain"
)

// Aggregated DNS cannot identify an unregistered client. A protected address
// therefore has a destination guard after the explicit source/route allows.
// Unknown sources never inherit the native firewall's ordinary default route.
func OpenWrtDNSGateGuards(p domain.OpenWrtPolicyProgram) []domain.DNSAddressSetKey {
	if p.DNS == nil || p.DNS.Gate == nil {
		return nil
	}
	var keys []domain.DNSAddressSetKey
	for _, group := range p.DNS.DomainGroups() {
		for _, family := range []domain.PathAddressFamily{domain.PathIPv4, domain.PathIPv6} {
			keys = append(keys, domain.DNSAddressSetKey{Resolver: p.DNS.Scope, Group: group.Version, Family: family})
		}
	}
	return keys
}

func OpenWrtDNSGateGuardExpressions(key domain.DNSAddressSetKey) []map[string]any {
	name, _ := OpenWrtDNSSetIdentity(key)
	family := "ip"
	if key.Family == domain.PathIPv6 {
		family = "ip6"
	}
	return []map[string]any{{"match": map[string]any{"op": "==", "left": map[string]any{"payload": map[string]any{"protocol": family, "field": "daddr"}}, "right": "@" + name}}, {"counter": nil}, {"drop": nil}}
}

func ValidOpenWrtDNSGate(g *domain.OpenWrtDNSGate) bool {
	if g == nil {
		return true
	}
	endpoint := func(a netip.AddrPort) bool {
		return a.IsValid() && a.Port() != 0 && a.Addr().Zone() == "" && !a.Addr().Is4In6() && a.Addr().IsLoopback()
	}
	// A bound class is queried through its egress, so its recursive endpoint is a
	// routable address: the local table would answer loopback before any rule.
	protected := func(a netip.AddrPort) bool {
		if len(g.UpstreamBindings) == 0 {
			return endpoint(a)
		}
		return a.IsValid() && a.Port() != 0 && a.Addr().Zone() == "" && !a.Addr().Is4In6() && a.Addr().IsGlobalUnicast()
	}
	if len(g.UpstreamBindings) != 0 && g.UpstreamSink == nil {
		return false
	}
	if len(g.UpstreamBindings) > domain.MaxOpenWrtDNSGroups {
		return false
	}
	if !g.Listen.IsValid() || g.Listen.Port() == 0 || g.Listen.Addr().Zone() != "" || g.Listen.Addr().Is4In6() || !(g.Listen.Addr().IsLoopback() || g.Listen.Addr().IsGlobalUnicast()) || !endpoint(g.Upstream) || !protected(g.ProtectedUpstream) ||
		g.Listen == g.Upstream || g.Listen == g.ProtectedUpstream || len(g.Forwarders) > 8 {
		return false
	}
	for i, a := range g.Forwarders {
		if !a.IsLoopback() || a.Is4In6() || a.Zone() != "" || slices.Contains(g.Forwarders[:i], a) {
			return false
		}
	}
	return true
}

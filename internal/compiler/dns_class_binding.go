package compiler

import (
	"bytes"
	"fmt"
	"net/netip"
	"slices"

	"switchyard/internal/domain"
)

// ResolveDNSClassMarks derives, for each DNS-class upstream binding, the egress
// the class's own traffic uses. Nothing is configured twice: the selector group
// (or single fixed egress) comes from the routes the policy already binds to the
// class, so DNS and traffic cannot name different egresses, and one selector
// switch moves both.
//
// A class with no route at all is Blocked, not unbound: the whole candidate set
// was unavailable, so queries must fail instead of using the host path.
func ResolveDNSClassMarks(policy domain.OpenWrtDNSPolicy, program domain.LinuxRoutedProgram, local *domain.LinuxLocalPolicy) ([]domain.DNSClassMarkRoute, error) {
	if policy.Gate == nil || len(policy.Gate.UpstreamBindings) == 0 {
		return nil, nil
	}
	field := "capabilities.dnsGate.upstreamBindings"
	probeMark := uint32(0)
	if local != nil {
		probeMark = local.ProbeMark
		if err := checkDNSUpstreamNotLocalClass(policy.Gate, local); err != nil {
			return nil, err
		}
	}
	if err := validDNSClassSink(policy.Gate, program); err != nil {
		return nil, err
	}
	if len(policy.Gate.UpstreamBindings) > domain.MaxOpenWrtDNSGroups {
		return nil, hostRouteUnsupported(field, "too many class bindings")
	}
	groups := policy.DomainGroups()
	var result []domain.DNSClassMarkRoute
	for index, binding := range policy.Gate.UpstreamBindings {
		if !slices.ContainsFunc(groups, func(g domain.DNSDomainGroup) bool { return g.Version == binding.Group }) {
			return nil, hostRouteUnsupported(field, "the binding names a domain class that is not in the policy")
		}
		if slices.ContainsFunc(policy.Gate.UpstreamBindings[:index], func(b domain.DNSClassUpstreamBinding) bool {
			return b.Group == binding.Group || b.Mark == binding.Mark
		}) {
			return nil, hostRouteUnsupported(field, "a class or mark is bound twice")
		}
		if binding.Mark == 0 || binding.Mask == 0 || binding.Mark & ^binding.Mask != 0 || probeMark&binding.Mask == binding.Mark {
			return nil, hostRouteUnsupported(field+".mark", "the mark is zero, outside its mask or collides with the probe mark")
		}
		resolved := domain.DNSClassMarkRoute{Group: binding.Group, Mark: binding.Mark, Mask: binding.Mask}
		var routes []domain.LinuxRouteSelection
		for _, dns := range policy.Routes {
			if dns.Group != binding.Group {
				continue
			}
			for _, route := range program.Routes {
				if route.RuleID == dns.RuleID && route.SubjectID == dns.SubjectID {
					routes = append(routes, route)
				}
			}
		}
		if len(routes) == 0 {
			resolved.Blocked = true
			result = append(result, resolved)
			continue
		}
		first := routes[0]
		for _, route := range routes[1:] {
			if route.SelectorID != first.SelectorID || route.SelectorID == "" && (route.EgressID != first.EgressID || route.Mark != first.Mark || route.Mask != first.Mask) {
				return nil, hostRouteUnsupported(field, "the class's routes use different egress choices")
			}
		}
		clash := func(marks ...uint32) bool { return slices.Contains(marks, binding.Mark) }
		if first.SelectorID != "" {
			group, ok := LinuxSelectorGroupOf(program, first.SelectorID)
			if !ok {
				return nil, hostRouteUnsupported(field, "the class's selector group is not published")
			}
			mask, _ := group.LinuxSelectorMarks()
			if mask != binding.Mask || slices.ContainsFunc(group.Candidates, func(c domain.LinuxSelectorCandidate) bool { return clash(c.Mark) }) {
				return nil, hostRouteUnsupported(field+".mark", "the mask differs from the class's egress mask or the mark equals an egress mark")
			}
			resolved.SelectorID = group.ID
		} else {
			if first.Mask != binding.Mask || clash(first.Mark) {
				return nil, hostRouteUnsupported(field+".mark", "the mask differs from the class's egress mask or the mark equals an egress mark")
			}
			resolved.EgressMark = first.Mark
		}
		result = append(result, resolved)
	}
	return result, nil
}

func dnsMarkText(leaseID string, index int, selectors []domain.LinuxSelectorGroup, route domain.DNSClassMarkRoute) (string, error) {
	comment := fmt.Sprintf("switchyard:%s:dns-class:%d", leaseID, index)
	match := fmt.Sprintf("meta mark & %#x == %#x", route.Mask, route.Mark)
	switch {
	case route.Blocked:
		return fmt.Sprintf("\t%s counter drop comment %q\n", match, comment), nil
	case route.SelectorID != "":
		group, ok := LinuxSelectorGroupOf(domain.LinuxRoutedProgram{Selectors: selectors}, route.SelectorID)
		if !ok {
			return "", ErrInvalidPlan
		}
		return fmt.Sprintf("\t%s counter goto %s comment %q\n", match, LinuxSelectorGroupName(group.ID), comment), nil
	default:
		return fmt.Sprintf("\t%s meta mark set ((meta mark & %#x) | %#x) counter return comment %q\n", match, ^route.Mask, route.EgressMark, comment), nil
	}
}

// checkDNSUpstreamNotLocalClass refuses a policy in which a local traffic class
// covers a protected upstream. Such a class would classify the gate's own
// query and rewrite its mark to the class's choice, so DNS would stop following
// the whitelisted class. The check is conservative: any overlap in destination,
// protocol and port is a conflict.
func checkDNSUpstreamNotLocalClass(gate *domain.OpenWrtDNSGate, local *domain.LinuxLocalPolicy) error {
	upstream := gate.ProtectedUpstream
	for _, class := range local.Classes {
		if !slices.ContainsFunc(class.Destinations, func(p netip.Prefix) bool { return p.Contains(upstream.Addr()) }) {
			continue
		}
		udpOrTCP := len(class.Protocols) == 0 || slices.Contains(class.Protocols, 17) || slices.Contains(class.Protocols, 6)
		port := len(class.DestinationPorts) == 0 || slices.ContainsFunc(class.DestinationPorts, func(r domain.PortRange) bool {
			return r.First <= upstream.Port() && upstream.Port() <= r.Last
		})
		if udpOrTCP && port {
			return hostRouteUnsupported("capabilities.localPolicy.classes", "local class "+class.ID+" covers the protected DNS upstream "+upstream.String())
		}
	}
	return nil
}

// validDNSClassSink checks the sink the bindings depend on. Its table must not
// be an egress table, and its priority must be a real, non-reserved RPDB slot.
func validDNSClassSink(gate *domain.OpenWrtDNSGate, program domain.LinuxRoutedProgram) error {
	field := "capabilities.dnsGate.upstreamSink"
	sink := gate.UpstreamSink
	if sink == nil || !validLinuxInterface(sink.Device) || sink.Table == 0 || sink.Table == 253 || sink.Table == 254 || sink.Table == 255 ||
		sink.Priority == 0 || sink.Priority >= 32766 {
		return hostRouteUnsupported(field, "bound classes need a sink device, a private table and a priority")
	}
	for _, group := range program.Selectors {
		for _, candidate := range group.Candidates {
			if candidate.Table == sink.Table || candidate.Interface == sink.Device {
				return hostRouteUnsupported(field, "the sink collides with an egress table or device")
			}
		}
	}
	for _, route := range program.Routes {
		if route.Table == sink.Table || route.Egress == sink.Device || route.LookupPriority == sink.Priority || route.TerminalPriority == sink.Priority {
			return hostRouteUnsupported(field, "the sink collides with an egress table, device or priority")
		}
	}
	return nil
}

// DNSClassSinkRPDB is the RPDB state the sink needs, one rule per bound mark.
func DNSClassSinkRPDB(sink domain.DNSClassSink, marks []domain.DNSClassMarkRoute) []domain.LinuxRPDBRule {
	rules := make([]domain.LinuxRPDBRule, 0, len(marks))
	for _, mark := range marks {
		rules = append(rules, domain.LinuxRPDBRule{Priority: sink.Priority, Selector: domain.LinuxRPDBMark,
			MarkValue: mark.Mark, MarkMask: mark.Mask, Action: domain.LinuxRPDBLookup, Table: sink.Table})
	}
	return rules
}

// RenderOpenWrtDNSClassChain renders the class DNS OUTPUT chain. It is a
// route-type hook on purpose: a changed mark must re-select the route. Selector
// groups are defined once by the policy fragment.
func RenderOpenWrtDNSClassChain(marks []domain.DNSClassMarkRoute, selectors []domain.LinuxSelectorGroup, leaseID string) ([]byte, error) {
	if !validPlanID(leaseID) || len(marks) == 0 || len(marks) > domain.MaxOpenWrtDNSGroups {
		return nil, ErrInvalidPlan
	}
	var out bytes.Buffer
	fmt.Fprintf(&out, "chain swy_%s_dnsclass {\n\ttype route hook output priority -150; policy accept;\n", leaseID)
	for i, route := range marks {
		text, err := dnsMarkText(leaseID, i, selectors, route)
		if err != nil {
			return nil, err
		}
		out.WriteString(text)
	}
	out.WriteString("}\n")
	return out.Bytes(), nil
}

// OpenWrtDNSClassMarks resolves the class DNS bindings of an OpenWrt policy
// against its own published routes and local classes. A policy without bindings
// resolves to nothing.
func OpenWrtDNSClassMarks(p domain.OpenWrtPolicyProgram) ([]domain.DNSClassMarkRoute, error) {
	if p.DNS == nil || p.DNS.Gate == nil || len(p.DNS.Gate.UpstreamBindings) == 0 {
		return nil, nil
	}
	return ResolveDNSClassMarks(*p.DNS, p.Routing, p.Local)
}

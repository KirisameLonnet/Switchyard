package compiler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"switchyard/internal/domain"
)

// Linux local-originated traffic reuses the same selector groups as forwarded
// traffic. A class's approved egress tuple derives the same group identity, so
// one atomic switch moves both directions; a second selector set would let the
// two directions disagree.

const maxLocalPolicyClasses = 64

func hostLocalSelectorID(egresses []string, bits int) string {
	// A local class is identified by its approved tuple and family. A socket
	// owner does not change the sweep: two classes with the same candidates
	// share one element, and their per-class matching is separate.
	return hostSelectorID(egresses, bits)
}

// LinuxLocalEgress is one leased egress a local class may select. It mirrors the
// forwarded capability fields the selector needs, so callers outside the
// compiler do not depend on internal types.
type LinuxLocalEgress struct {
	ID               string
	LeaseID          string
	Interface        string
	Gateway          netip.Addr
	WireGuard        *domain.LinuxWireGuardPath
	Mark             uint32
	Mask             uint32
	Table            uint32
	LookupPriority   uint32
	TerminalPriority uint32
	State            string
}

func (e LinuxLocalEgress) capability() hostEgressCapability {
	state := e.State
	if state == "" {
		state = hostEgressAvailable
	}
	return hostEgressCapability{ID: e.ID, LeaseID: e.LeaseID, Interface: e.Interface, Gateway: e.Gateway,
		WireGuard: e.WireGuard, Mark: e.Mark, Mask: e.Mask, Table: e.Table, LookupPriority: e.LookupPriority,
		TerminalPriority: e.TerminalPriority, State: state}
}

// ResolveLinuxLocalPolicy lowers the node's declared local classes into OUTPUT
// classifications and selector groups. Every class needs at least one usable
// candidate; a class with no route stays uncovered by this version's policy.
func ResolveLinuxLocalPolicy(policy domain.LinuxLocalPolicy, egresses []LinuxLocalEgress) (domain.LinuxLocalPolicy, error) {
	capabilities := make([]hostEgressCapability, 0, len(egresses))
	for _, egress := range egresses {
		capabilities = append(capabilities, egress.capability())
	}
	return resolveLinuxLocalPolicy(policy, capabilities)
}

func resolveLinuxLocalPolicy(policy domain.LinuxLocalPolicy, egresses []hostEgressCapability) (domain.LinuxLocalPolicy, error) {
	var empty domain.LinuxLocalPolicy
	if len(policy.Classes) > maxLocalPolicyClasses || policy.ProbeMark == 0 {
		return empty, hostRouteUnsupported("capabilities.localPolicy", "invalid local policy declaration")
	}
	seen := make(map[string]bool, len(policy.Classes))
	groups := make(map[string]domain.LinuxSelectorGroup)
	order := make([]string, 0, len(policy.Classes))
	result := policy
	result.Routes = nil
	result.Selectors = nil
	for _, class := range policy.Classes {
		if !validLocalClass(class) || seen[class.ID] {
			return empty, hostRouteUnsupported("capabilities.localPolicy.classes", "invalid or repeated local class")
		}
		seen[class.ID] = true
		bits := localFamilyBits(class.Family)
		group, found, err := hostLocalSelectorGroup(class, egresses, bits)
		if err != nil {
			return empty, err
		}
		if !found {
			continue
		}
		if previous, exists := groups[group.ID]; exists {
			if sameHostSelector(previous, group) == false {
				return empty, hostRouteUnsupported("capabilities.localPolicy.classes", "one local candidate tuple resolves to different candidates")
			}
		} else {
			groups[group.ID] = group
			order = append(order, group.ID)
		}
		route := domain.LinuxLocalRoute{ClassID: class.ID, Family: class.Family, SelectorID: group.ID}
		route.Protocols = append([]uint8{}, class.Protocols...)
		route.SocketOwnerUID = class.SocketOwnerUID
		if len(class.Protocols) == 1 && len(class.DestinationPorts) == 1 {
			route.Transport = &domain.LinuxRoutedTransport{Protocol: class.Protocols[0],
				First: class.DestinationPorts[0].First, Last: class.DestinationPorts[0].Last}
		}
		if candidate, ok := group.CandidateOf(group.Initial); ok {
			route.EgressID, route.EgressLeaseID = candidate.EgressID, candidate.LeaseID
			route.Egress, route.Gateway = candidate.Interface, candidate.Gateway
			route.Mark, route.Mask, route.Table = candidate.Mark, candidate.Mask, candidate.Table
		}
		for _, destination := range class.Destinations {
			one := route
			one.Destination = destination.Addr()
			if destination.Bits() != one.Destination.BitLen() {
				one.DestinationLast = domain.LastPrefixAddress(destination)
			}
			one.SelectorID = group.ID
			result.Routes = append(result.Routes, one)
		}
	}
	slices.Sort(order)
	result.Selectors = make([]domain.LinuxSelectorGroup, 0, len(order))
	for _, id := range order {
		result.Selectors = append(result.Selectors, groups[id])
	}
	return result, nil
}

// hostLocalSelectorGroup picks the approved candidates of one local class in
// the same order the forwarding path uses.
func hostLocalSelectorGroup(class domain.LinuxLocalPolicyClass, egresses []hostEgressCapability,
	bits int,
) (domain.LinuxSelectorGroup, bool, error) {
	if len(class.Egresses) < 2 || len(class.Egresses) > maxLinuxSelectorCandidates {
		return domain.LinuxSelectorGroup{}, false, nil
	}
	if len(egresses) == 0 {
		return domain.LinuxSelectorGroup{}, false, hostRouteUnsupported("capabilities.localPolicy.classes", "no leased egress is available")
	}
	family := domain.PathIPv4
	if bits == 128 {
		family = domain.PathIPv6
	}
	group := domain.LinuxSelectorGroup{ID: hostLocalSelectorID(class.Egresses, bits), Family: family}
	seen := make(map[string]bool, len(class.Egresses))
	initial, found := domain.SelectorPosition(0), false
	for index, target := range class.Egresses {
		if seen[target] {
			return domain.LinuxSelectorGroup{}, false, hostRouteUnsupported("capabilities.localPolicy.classes", "the local class repeats a candidate egress")
		}
		seen[target] = true
		cap, ok := scopedHostEgress(egresses, target, bits)
		if !ok || cap.State == hostEgressUnknown {
			return domain.LinuxSelectorGroup{}, false, hostRouteUnsupported("capabilities.localPolicy.classes", "no leased egress for an approved candidate")
		}
		position := domain.SelectorPosition(index)
		candidate := domain.LinuxSelectorCandidate{Position: position, EgressID: cap.ID, LeaseID: cap.LeaseID,
			Interface: cap.Interface, Gateway: cap.Gateway, Mark: cap.Mark, Mask: cap.Mask, Table: cap.Table}
		if cap.WireGuard != nil {
			peer := cap.WireGuard.Local
			candidate.WireGuard = &peer
		}
		group.Candidates = append(group.Candidates, candidate)
		if !found && cap.State == hostEgressAvailable {
			initial, found = position, true
		}
	}
	if !found {
		return domain.LinuxSelectorGroup{}, false, nil
	}
	group.Initial = initial
	if !validLinuxSelector(group, bits) {
		return domain.LinuxSelectorGroup{}, false, hostRouteUnsupported("capabilities.localPolicy.classes", "invalid local selector group")
	}
	return group, true, nil
}

func sameHostSelector(a, b domain.LinuxSelectorGroup) bool {
	if a.ID != b.ID || a.Family != b.Family || a.Initial != b.Initial || len(a.Candidates) != len(b.Candidates) {
		return false
	}
	for index := range a.Candidates {
		if a.Candidates[index] != b.Candidates[index] {
			return false
		}
	}
	return true
}

func localFamilyBits(family domain.PathAddressFamily) int {
	if family == domain.PathIPv6 {
		return 128
	}
	return 32
}

func validLocalClass(class domain.LinuxLocalPolicyClass) bool {
	if class.ID == "" || len(class.ID) > 128 || class.Family != domain.PathIPv4 && class.Family != domain.PathIPv6 ||
		len(class.Destinations) == 0 || len(class.Destinations) > maxHostRoutePairs/8 || len(class.Egresses) == 0 {
		return false
	}
	bits := localFamilyBits(class.Family)
	for _, destination := range class.Destinations {
		if !destination.IsValid() || destination != destination.Masked() || destination.Addr().BitLen() != bits ||
			!destination.Addr().IsGlobalUnicast() {
			return false
		}
	}
	for _, protocol := range class.Protocols {
		if protocol != 6 && protocol != 17 && protocol != 1 && protocol != 58 {
			return false
		}
	}
	for _, ports := range class.DestinationPorts {
		if ports.First == 0 || ports.Last < ports.First {
			return false
		}
	}
	if len(class.DestinationPorts) != 0 && (len(class.Protocols) != 1 || class.Protocols[0] != 6 && class.Protocols[0] != 17) {
		return false
	}
	return true
}

// RenderLinuxLocalRouteNFT returns the OUTPUT classification transaction. The
// node installs it in its own leased OUTPUT chain; it never touches the
// forwarded classifier or guard.
func RenderLinuxLocalRouteNFT(policy domain.LinuxLocalPolicy, chain domain.LinuxRouteChain) ([]byte, error) {
	if !validRouteChain(chain) || policy.ProbeMark == 0 || len(policy.Classes) > maxLocalPolicyClasses {
		return nil, ErrInvalidPlan
	}
	entries := []any{flushRouteChain(chain)}
	// Exclusions come first and are absolute: the reserved probe mark and the
	// proxy-client underlay prefixes must never be reclassified by business
	// policy, whatever a later class matches.
	entries = append(entries, addRouteRule(chain, []any{
		routeMatch("==", routeMeta("mark"), policy.ProbeMark),
		map[string]any{"return": nil},
	}))
	for _, underlay := range policy.UnderlayPrefixes {
		if !underlay.IsValid() || underlay != underlay.Masked() || !underlay.Addr().IsGlobalUnicast() {
			return nil, ErrInvalidPlan
		}
		entries = append(entries, addRouteRule(chain, []any{
			routeMatch("==", routePayload(underlay.Addr(), "daddr"), prefixMatchValue(underlay)),
			map[string]any{"return": nil},
		}))
	}
	for _, route := range policy.Routes {
		expressions := localRouteSelectors(route)
		if group, selected := LinuxSelectorGroupOf(domain.LinuxRoutedProgram{Selectors: policy.Selectors}, route.SelectorID); selected {
			if candidate, ok := group.CandidateOf(group.Initial); !ok || candidate.EgressID != route.EgressID {
				return nil, ErrInvalidPlan
			}
			entries = append(entries, addRouteRule(chain, append(expressions,
				map[string]any{"goto": map[string]any{"target": LinuxSelectorGroupName(group.ID)}})))
			continue
		}
		entries = append(entries, addRouteRule(chain, append(expressions,
			map[string]any{"mangle": map[string]any{"key": routeMeta("mark"),
				"value": routeBinary("|", routeBinary("&", routeMeta("mark"), ^route.Mask), route.Mark)}},
			map[string]any{"return": nil},
		)))
	}
	return json.Marshal(map[string]any{"nftables": entries})
}

func localRouteSelectors(route domain.LinuxLocalRoute) []any {
	expressions := []any{routeAddressMatch(route.Destination, route.DestinationLast, "daddr")}
	if route.SocketOwnerUID != nil {
		// meta skuid is the socket owner of the local process; it is a native
		// condition, not an interface or hostname convention.
		expressions = append(expressions, routeMatch("==", routeMeta("skuid"), *route.SocketOwnerUID))
	}
	for _, protocol := range route.Protocols {
		if name := linuxTransportProtocolName(protocol); name != "" {
			expressions = append(expressions, routeMatch("==", routeMeta("l4proto"), protocol))
			_ = name
		} else {
			expressions = append(expressions, routeMatch("==", routeMeta("l4proto"), protocol))
		}
	}
	if route.Transport != nil {
		transport := route.Transport
		payload := map[string]any{"payload": map[string]string{"protocol": linuxTransportProtocolName(transport.Protocol), "field": "dport"}}
		if transport.First == transport.Last {
			expressions = append(expressions, routeMatch("==", payload, transport.First))
		} else {
			expressions = append(expressions, routeMatch("==", payload, map[string]any{"range": []uint16{transport.First, transport.Last}}))
		}
	}
	return expressions
}

func prefixMatchValue(prefix netip.Prefix) any {
	if prefix.Bits() == prefix.Addr().BitLen() {
		return prefix.Addr().String()
	}
	return map[string]any{"prefix": map[string]any{"addr": prefix.Addr().String(), "len": prefix.Bits()}}
}

// RenderOpenWrtLocalPolicy renders the local OUTPUT classification as one fw4
// text include. Selector groups keep the same identity as the forwarded path,
// so fw4's single element switch moves both directions.
func RenderOpenWrtLocalPolicy(policy domain.LinuxLocalPolicy, leaseID string) ([]byte, error) {
	return renderOpenWrtLocalPolicy(policy, leaseID, true)
}

// RenderOpenWrtLocalPolicyChain renders only the OUTPUT chain. The OpenWrt
// policy fragment already defines every selector group once, so embedding the
// definitions again would duplicate objects in the same fw4 load.
func RenderOpenWrtLocalPolicyChain(policy domain.LinuxLocalPolicy, leaseID string) ([]byte, error) {
	return renderOpenWrtLocalPolicy(policy, leaseID, false)
}

func renderOpenWrtLocalPolicy(policy domain.LinuxLocalPolicy, leaseID string, withSelectors bool) ([]byte, error) {
	if leaseID == "" || !validPlanID(leaseID) || policy.ProbeMark == 0 || len(policy.Classes) > maxLocalPolicyClasses ||
		len(policy.Selectors) > maxLocalPolicyClasses {
		return nil, ErrInvalidPlan
	}
	var out bytes.Buffer
	if withSelectors {
		for _, group := range policy.Selectors {
			text, err := LinuxSelectorText(group, "fw4")
			if err != nil {
				return nil, err
			}
			out.Write(text)
		}
	}
	// The local classifier is a base chain in the fw4 table. fw4 loads the
	// include as root, and a hook chain from an include is valid nft syntax;
	// it is recreated on every fw4 reload with the rest of the fragment.
	chain := "swy_" + leaseID + "_local"
	fmt.Fprintf(&out, "chain %s {\n\ttype filter hook output priority -150; policy accept;\n", chain)
	fmt.Fprintf(&out, "\tmeta mark %#x counter return comment %q\n", policy.ProbeMark, "switchyard:"+leaseID+":local-probe")
	for i, underlay := range policy.UnderlayPrefixes {
		if !underlay.IsValid() || underlay != underlay.Masked() || !underlay.Addr().IsGlobalUnicast() {
			return nil, ErrInvalidPlan
		}
		family := "ip"
		if underlay.Addr().Is6() {
			family = "ip6"
		}
		fmt.Fprintf(&out, "\t%s daddr %s counter return comment %q\n", family, underlay,
			fmt.Sprintf("switchyard:%s:local-underlay:%d", leaseID, i))
	}
	for i, route := range policy.Routes {
		group, ok := LinuxSelectorGroupOf(domain.LinuxRoutedProgram{Selectors: policy.Selectors}, route.SelectorID)
		if !ok {
			return nil, ErrInvalidPlan
		}
		candidate, ok := group.CandidateOf(group.Initial)
		if !ok || candidate.EgressID != route.EgressID {
			return nil, ErrInvalidPlan
		}
		selector := localRouteTextSelectors(route)
		fmt.Fprintf(&out, "\t%s goto %s comment %q\n", selector, LinuxSelectorGroupName(group.ID),
			fmt.Sprintf("switchyard:%s:local:%d", leaseID, i))
	}
	out.WriteString("}\n")
	if out.Len() > MaxOpenWrtFW4Fragment {
		return nil, ErrInvalidPlan
	}
	return out.Bytes(), nil
}

func localRouteTextSelectors(route domain.LinuxLocalRoute) string {
	parts := []string{localAddressText(route.Destination, route.DestinationLast)}
	if route.SocketOwnerUID != nil {
		parts = append(parts, fmt.Sprintf("meta skuid %d", *route.SocketOwnerUID))
	}
	for _, protocol := range route.Protocols {
		if name := linuxTransportProtocolName(protocol); name != "" {
			parts = append(parts, "meta l4proto "+name)
			continue
		}
		parts = append(parts, fmt.Sprintf("meta l4proto %d", protocol))
	}
	if route.Transport != nil {
		name := linuxTransportProtocolName(route.Transport.Protocol)
		if route.Transport.First == route.Transport.Last {
			parts = append(parts, fmt.Sprintf("%s dport %d", name, route.Transport.First))
		} else {
			parts = append(parts, fmt.Sprintf("%s dport %d-%d", name, route.Transport.First, route.Transport.Last))
		}
	}
	return strings.Join(parts, " ")
}

func localAddressText(first, last netip.Addr) string {
	family := "ip"
	if first.Is6() {
		family = "ip6"
	}
	if last.IsValid() && last != first {
		return fmt.Sprintf("%s daddr %s-%s", family, first, last)
	}
	return fmt.Sprintf("%s daddr %s", family, first)
}

package compiler

import (
	"net/netip"
	"slices"

	"switchyard/internal/domain"
)

// addressClassSetThreshold is the per-rule destination prefix count above
// which one rule no longer fits the per-prefix classification path. Below it
// the existing classifier keeps its exact per-packet proofs, including
// WireGuard next hops that must be checked for every destination.
const addressClassSetThreshold = 256

// addressClassLargeRules orders a policy's rules and reports whether any of
// them holds a destination list large enough to need an interval set. A policy
// without one keeps the existing classifier path unchanged.
func addressClassLargeRules(policy domain.Policy) ([]domain.Rule, bool, error) {
	rules, err := orderedPolicyRules(policy)
	if err != nil {
		return nil, false, CompileDiagnostic{Code: "invalid-intent", Field: "intent", Details: err.Error()}
	}
	large := false
	for _, rule := range rules {
		large = large || len(rule.Match.Destinations) > addressClassSetThreshold
	}
	return rules, large, nil
}

// addressClassSetRequired selects the ordered interval-set compiler once the
// per-prefix path can no longer hold the whole node's routes.
func addressClassSetRequired(policy domain.Policy, sources int) bool {
	rules, large, err := addressClassLargeRules(policy)
	if err != nil || !large {
		return false
	}
	prefixes := addressClassPrefixCount(rules)
	return prefixes > addressClassSetThreshold || prefixes*max(sources, 1) > maxHostRoutePairs
}

// addressClassPrefixCount counts the destination prefixes the per-prefix path
// would expand.
func addressClassPrefixCount(rules []domain.Rule) int {
	total := 0
	for _, rule := range rules {
		total += len(rule.Match.Destinations)
	}
	return total
}

// orderedRuleClass is one first-match class of the ordered compiler: a rule's
// transport predicates over either an interval set or a small explicit span
// list. Classes are emitted in policy order.
type orderedRuleClass struct {
	ruleID      string
	action      domain.Action
	sourceSpans []domain.LinuxAddressInterval
	spans       []domain.LinuxAddressInterval
	transport   *domain.LinuxRoutedTransport
	protocol    *uint8
}

// orderedRuleTransports expands one rule's protocol and port predicates into
// the single-protocol classes a Linux route selection can express.
func orderedRuleTransports(match domain.Match) ([]orderedRuleClass, error) {
	if match.NegateProtocols || match.NegateDestinationPorts {
		return nil, hostRouteUnsupported("intent.rules", "a negated protocol or port predicate cannot be expressed in a set-backed rule")
	}
	if len(match.DestinationPorts) == 0 {
		if len(match.Protocols) == 0 {
			return []orderedRuleClass{{}}, nil
		}
		classes := make([]orderedRuleClass, 0, len(match.Protocols))
		for _, protocol := range match.Protocols {
			p := protocol
			classes = append(classes, orderedRuleClass{protocol: &p})
		}
		return classes, nil
	}
	protocols := match.Protocols
	if len(protocols) == 0 {
		protocols = []uint8{6, 17, 132}
	}
	var classes []orderedRuleClass
	for _, protocol := range protocols {
		if !hasPorts(protocol) {
			return nil, hostRouteUnsupported("intent.rules", "a destination port predicate requires TCP, UDP or SCTP")
		}
		if linuxTransportProtocolName(protocol) == "" {
			return nil, hostRouteUnsupported("intent.rules", "this Linux profile cannot express destination ports for protocol "+itoa(int(protocol)))
		}
		for _, ports := range match.DestinationPorts {
			p := protocol
			classes = append(classes, orderedRuleClass{transport: &domain.LinuxRoutedTransport{Protocol: p, First: ports.First, Last: ports.Last}})
		}
	}
	return classes, nil
}

func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	var digits []byte
	for value > 0 {
		digits = append([]byte{byte('0' + value%10)}, digits...)
		value /= 10
	}
	return string(digits)
}

// planOrderedRuleClasses lowers one role's policy into first-match classes.
// Every rule keeps its own predicates; rules are never made disjoint, because
// the native chains evaluate them in order and stop at the first match. The
// default action becomes the final fallback rule.
func planOrderedRuleClasses(program *domain.LinuxRoutedProgram, source domain.LinuxForwardBlock, policy domain.Policy,
	scope *domain.LinuxBlockScope, budget int, unreachable func(domain.Action) []LinuxDevicePolicyEgress,
) ([]orderedRuleClass, error) {
	rules, _, err := addressClassLargeRules(policy)
	if err != nil {
		return nil, err
	}
	host := source.Source.Addr()
	allowed := normalizeAddressIntervals(linuxPolicyDestinations(AddressClass{
		First: minimumAddress(host.BitLen()), Last: maximumAddress(host.BitLen())}, scope))
	// A destination-only block rule cannot be represented positionally in a
	// routing program, so its destinations are excluded from later rules.
	// Any other block predicate needs an explicit native drop rule.
	var classes []orderedRuleClass
	excluded := allowed
	for _, rule := range rules {
		match := rule.Match
		sourceSpans, fullSource, err := orderedRuleSourceSpans(match, source.Source)
		if err != nil {
			return nil, err
		}
		if rule.Action.Kind == domain.ActionBlock {
			if !fullSource && len(sourceSpans) == 0 {
				continue
			}
			if !fullSource {
				return nil, hostRouteUnsupported("intent.rules."+rule.ID,
					"a source predicate partially overlaps a CIDR role source")
			}
			if len(match.Protocols) != 0 || len(match.DestinationPorts) != 0 {
				return nil, hostRouteUnsupported("intent.rules."+rule.ID,
					"a large-prefix policy supports block rules only as destination-only exclusions")
			}
			claim, err := orderedRuleDestinations(program, match, allowed, budget)
			if err != nil {
				return nil, err
			}
			excluded = subtractAddressIntervals(excluded, claim)
			continue
		}
		if (!fullSource && len(sourceSpans) == 0) || rule.Action.Kind != domain.ActionRoute {
			continue
		}
		transports, err := orderedRuleTransports(match)
		if err != nil {
			return nil, err
		}
		claim, err := orderedRuleDestinations(program, match, excluded, budget)
		if err != nil {
			return nil, err
		}
		if len(claim) == 0 {
			continue
		}
		if unreachable != nil {
			if blocked := unreachable(rule.Action); len(blocked) != 0 {
				if !fullSource {
					return nil, hostRouteUnsupported("intent.rules."+rule.ID,
						"an unreachable egress cannot partially overlap a CIDR role source")
				}
				// A rule the node cannot reach stays inside the managed
				// block: its destination is removed from every later rule and
				// from the default, so the internet-scope drop rule ends it.
				// Never let the packet fall through to a later egress.
				for _, exit := range blocked {
					recordUnavailableLinuxDeviceEgress(program, exit, source.Source.Addr().BitLen())
				}
				excluded = subtractAddressIntervals(excluded, claim)
				continue
			}
		}
		for _, transport := range transports {
			transport.ruleID = rule.ID
			if transport.ruleID == "" {
				transport.ruleID = "default"
			}
			transport.action = rule.Action
			transport.sourceSpans = sourceSpans
			transport.spans = claim
			classes = append(classes, transport)
		}
	}
	if policy.Default == nil {
		return nil, ErrInvalidPlan
	}
	defaultRule := domain.Rule{ID: "default", Action: *policy.Default, Match: domain.Match{}}
	if defaultRule.Action.Kind == domain.ActionRoute {
		transports, err := orderedRuleTransports(defaultRule.Match)
		if err != nil {
			return nil, err
		}
		claim, err := orderedRuleDestinations(program, defaultRule.Match, excluded, budget)
		if err != nil {
			return nil, err
		}
		if len(claim) == 0 {
			return classes, nil
		}
		for _, transport := range transports {
			transport.ruleID = defaultRule.ID
			transport.action = defaultRule.Action
			transport.spans = claim
			classes = append(classes, transport)
		}
	}
	return classes, nil
}

// orderedRuleSourceAdmits reports whether the role's observed source falls
// inside a rule's source predicate. The role classification already narrowed
// the traffic to that host, so the predicate either admits or excludes it.
func orderedRuleSourceAdmits(match domain.Match, host netip.Addr) (bool, error) {
	if len(match.Sources) == 0 {
		return true, nil
	}
	if match.NegateSources && !hasFamily(match.Sources, host) {
		return false, hostRouteUnsupported("intent.rules", "a negated source predicate lacks a prefix for the role address family")
	}
	return containsIP(match.Sources, host) != match.NegateSources, nil
}

// orderedRuleSourceSpans intersects (or subtracts, when negated) a rule's
// source predicate against the role's source prefix. A full match returns
// fullSource=true with nil spans; a narrowed match returns the exact intervals
// inside the role prefix with fullSource=false.
func orderedRuleSourceSpans(match domain.Match, source netip.Prefix) ([]domain.LinuxAddressInterval, bool, error) {
	if len(match.Sources) == 0 {
		return nil, true, nil
	}
	canonical := source.Masked()
	if canonical.Bits() == canonical.Addr().BitLen() {
		admits, err := orderedRuleSourceAdmits(match, canonical.Addr())
		return nil, admits, err
	}
	if match.NegateSources && !hasFamily(match.Sources, canonical.Addr()) {
		return nil, false, hostRouteUnsupported("intent.rules", "a negated source predicate lacks a prefix for the role address family")
	}
	role := []domain.LinuxAddressInterval{{First: canonical.Addr(), Last: domain.LastPrefixAddress(canonical)}}
	matched := prefixAddressIntervals(match.Sources)
	var selected []domain.LinuxAddressInterval
	if match.NegateSources {
		selected = subtractAddressIntervals(role, matched)
	} else {
		selected = intersectAddressIntervals(role, matched)
	}
	selected = normalizeAddressIntervals(selected)
	if len(selected) == 0 {
		return nil, false, nil
	}
	if len(selected) == 1 && selected[0] == role[0] {
		return nil, true, nil
	}
	return selected, false, nil
}

// orderedRuleSourcePrefixAdmits reports whether a role's source prefix falls
// wholly inside (or outside) a rule's source predicate. A CIDR source that
// only partially overlaps the predicate is refused instead of misclassifying
// part of the subnet.
func orderedRuleSourcePrefixAdmits(match domain.Match, source netip.Prefix) (bool, error) {
	if len(match.Sources) == 0 {
		return true, nil
	}
	canonical := source.Masked()
	if canonical.Bits() == canonical.Addr().BitLen() {
		return orderedRuleSourceAdmits(match, canonical.Addr())
	}
	if match.NegateSources && !hasFamily(match.Sources, canonical.Addr()) {
		return false, hostRouteUnsupported("intent.rules", "a negated source predicate lacks a prefix for the role address family")
	}
	role := []domain.LinuxAddressInterval{{First: canonical.Addr(), Last: domain.LastPrefixAddress(canonical)}}
	matched := prefixAddressIntervals(match.Sources)
	overlap := intersectAddressIntervals(role, matched)
	if len(overlap) == 0 {
		return match.NegateSources, nil
	}
	if len(subtractAddressIntervals(role, matched)) == 0 {
		return !match.NegateSources, nil
	}
	return false, hostRouteUnsupported("intent.rules", "a source predicate partially overlaps a CIDR role source")
}

// orderedRuleDestinations resolves a rule's destination predicate against the
// addresses the node may route. Interval sets are registered in setForSpans
// once the selected exit is known (WireGuard exits keep explicit spans).
func orderedRuleDestinations(program *domain.LinuxRoutedProgram, match domain.Match, allowed []domain.LinuxAddressInterval,
	budget int,
) ([]domain.LinuxAddressInterval, error) {
	_ = program
	_ = budget
	own := allowed
	if len(match.Destinations) != 0 {
		if match.NegateDestinations {
			return nil, hostRouteUnsupported("intent.rules", "a negated destination predicate cannot be expressed in a set-backed rule")
		}
		own = intersectAddressIntervals(prefixAddressIntervals(match.Destinations), allowed)
	}
	own = normalizeAddressIntervals(own)
	if len(own) == 0 {
		return nil, nil
	}
	return own, nil
}

// setForSpans returns the interval set an ordered class uses, registering it
// whenever the class has more than one contiguous span so every multi-prefix
// IP list compiles to a single nftables rule.
func setForSpans(program *domain.LinuxRoutedProgram, spans []domain.LinuxAddressInterval, budget int) (string, error) {
	if len(spans) <= 1 {
		return "", nil
	}
	return registerRoutedAddressSet(program, intervalAddressPrefixes(spans), budget)
}

// appendLinuxOrderedRoutes lowers a policy that holds at least one large
// destination list into ordered route selections. Rules keep their own protocol,
// port and source predicates; the native chain evaluates them in policy order
// and stops at the first match, so no rule is made disjoint.
func appendLinuxOrderedRoutes(program *domain.LinuxRoutedProgram, source domain.LinuxForwardBlock, policy domain.Policy,
	scope *domain.LinuxBlockScope, exits map[linuxDeviceEgressKey]LinuxDevicePolicyEgress, owned, selectors bool, budget int,
) error {
	family := domain.PathAddressFamily(nativeEgressFamily(source.Source.Addr()))
	// A rule whose every declared egress the node cannot reach is a managed
	// block, resolved once here so planning and reporting agree.
	unreachable := func(action domain.Action) []LinuxDevicePolicyEgress {
		choices := append([]string{action.Egress}, action.Alternatives...)
		blocked := make([]LinuxDevicePolicyEgress, 0, len(choices))
		for _, candidate := range choices {
			exit, known := exits[linuxDeviceEgressKey{candidate, family}]
			if known && !exit.Unavailable {
				return nil
			}
			if known {
				blocked = append(blocked, exit)
			}
		}
		return blocked
	}
	classes, err := planOrderedRuleClasses(program, source, policy, scope, budget, unreachable)
	if err != nil {
		return err
	}
	program.Ordered = true
	for _, class := range classes {
		choices := append([]string{class.action.Egress}, class.action.Alternatives...)
		for _, candidate := range choices {
			if _, known := exits[linuxDeviceEgressKey{candidate, family}]; !known {
				return hostRouteUnsupported("intent.rules."+class.ruleID, "an egress choice is absent from the verified Linux template")
			}
		}
		group, selects, err := deviceSelectorGroup(class.ruleID, choices, exits, family, source.Source.Addr().BitLen(), selectors)
		if err != nil {
			return err
		}
		initialPosition := domain.SelectorPosition(0)
		if selects {
			if !slices.ContainsFunc(program.Selectors, func(g domain.LinuxSelectorGroup) bool { return g.ID == group.ID }) {
				program.Selectors = append(program.Selectors, group)
			}
			for _, candidate := range choices {
				if exit := exits[linuxDeviceEgressKey{candidate, family}]; exit.Unavailable {
					recordUnavailableLinuxDeviceEgress(program, exit, source.Source.Addr().BitLen())
				}
			}
			initialPosition = group.Initial
		}
		hasWireGuard := false
		for _, candidate := range choices {
			if exits[linuxDeviceEgressKey{candidate, family}].WireGuard != nil {
				hasWireGuard = true
				break
			}
		}
		var set string
		if !hasWireGuard {
			set, err = setForSpans(program, class.spans, budget)
			if err != nil {
				return err
			}
		}
		if !selects {
			found := false
			for index, candidate := range choices {
				exit := exits[linuxDeviceEgressKey{candidate, family}]
				if exit.Unavailable {
					recordUnavailableLinuxDeviceEgress(program, exit, source.Source.Addr().BitLen())
					continue
				}
				initialPosition, found = domain.SelectorPosition(index), true
				break
			}
			if !found {
				continue
			}
		}
		exit := exits[linuxDeviceEgressKey{choices[initialPosition], family}]
		if exit.Unavailable {
			continue
		}
		if set != "" {
			if len(class.sourceSpans) == 0 {
				route, ok := linuxDeviceSetRouteSelection(class.ruleID, source, set, exit, class.transport, class.protocol, owned)
				if !ok {
					return CompileDiagnostic{Code: "invalid-intent", Field: "intent.rules." + class.ruleID,
						Details: "an ordered set selection failed native validation"}
				}
				if selects {
					route.SelectorID = group.ID
				}
				route.Ordered = true
				program.Routes = append(program.Routes, route)
				if len(program.Routes) > maxHostRoutePairs {
					return ErrPolicyClassLimit
				}
			} else {
				for _, srcSpan := range class.sourceSpans {
					route, ok := linuxDeviceSetRouteSelectionForSpan(class.ruleID, source, srcSpan, set, exit, class.transport, class.protocol, owned)
					if !ok {
						return CompileDiagnostic{Code: "invalid-intent", Field: "intent.rules." + class.ruleID,
							Details: "an ordered set selection failed native validation"}
					}
					if selects {
						route.SelectorID = group.ID
					}
					route.Ordered = true
					program.Routes = append(program.Routes, route)
					if len(program.Routes) > maxHostRoutePairs {
						return ErrPolicyClassLimit
					}
				}
			}
		} else {
			if len(class.sourceSpans) == 0 {
				for _, span := range class.spans {
					route, ok := linuxDeviceRouteSelection(class.ruleID, source, span, exit, class.transport, class.protocol, owned)
					if !ok {
						continue
					}
					if selects {
						route.SelectorID = group.ID
					}
					route.Ordered = true
					program.Routes = append(program.Routes, route)
					if len(program.Routes) > maxHostRoutePairs {
						return ErrPolicyClassLimit
					}
				}
			} else {
				for _, srcSpan := range class.sourceSpans {
					for _, span := range class.spans {
						route, ok := linuxDeviceRouteSelectionForSpan(class.ruleID, source, srcSpan, span, exit, class.transport, class.protocol, owned)
						if !ok {
							continue
						}
						if selects {
							route.SelectorID = group.ID
						}
						route.Ordered = true
						program.Routes = append(program.Routes, route)
						if len(program.Routes) > maxHostRoutePairs {
							return ErrPolicyClassLimit
						}
					}
				}
			}
		}
	}
	return nil
}

func minimumAddress(bits int) netip.Addr {
	if bits == 128 {
		return netip.IPv6Unspecified()
	}
	return netip.IPv4Unspecified()
}

func maximumAddress(bits int) netip.Addr {
	if bits == 128 {
		return netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
	}
	return netip.MustParseAddr("255.255.255.255")
}

// normalizeAddressIntervals sorts, merges and drops empty intervals.
func normalizeAddressIntervals(in []domain.LinuxAddressInterval) []domain.LinuxAddressInterval {
	intervals := make([]domain.LinuxAddressInterval, 0, len(in))
	for _, interval := range in {
		if interval.First.IsValid() && interval.Last.IsValid() && interval.First.BitLen() == interval.Last.BitLen() &&
			interval.First.Compare(interval.Last) <= 0 {
			intervals = append(intervals, interval)
		}
	}
	slices.SortFunc(intervals, func(a, b domain.LinuxAddressInterval) int {
		if n := a.First.Compare(b.First); n != 0 {
			return n
		}
		return a.Last.Compare(b.Last)
	})
	merged := make([]domain.LinuxAddressInterval, 0, len(intervals))
	for _, interval := range intervals {
		if len(merged) == 0 {
			merged = append(merged, interval)
			continue
		}
		last := &merged[len(merged)-1]
		next := last.Last.Next()
		if !next.IsValid() || interval.First.Compare(next) <= 0 {
			if interval.Last.Compare(last.Last) > 0 {
				last.Last = interval.Last
			}
			continue
		}
		merged = append(merged, interval)
	}
	return merged
}

// intersectAddressIntervals returns the intersection of two normalized lists.
func intersectAddressIntervals(a, b []domain.LinuxAddressInterval) []domain.LinuxAddressInterval {
	a, b = normalizeAddressIntervals(a), normalizeAddressIntervals(b)
	var result []domain.LinuxAddressInterval
	for i, j := 0, 0; i < len(a) && j < len(b); {
		first, last := a[i].First, a[i].Last
		if b[j].First.Compare(first) > 0 {
			first = b[j].First
		}
		if b[j].Last.Compare(last) < 0 {
			last = b[j].Last
		}
		if first.Compare(last) <= 0 {
			result = append(result, domain.LinuxAddressInterval{First: first, Last: last})
		}
		if a[i].Last.Compare(b[j].Last) < 0 {
			i++
		} else {
			j++
		}
	}
	return result
}

// subtractAddressIntervals removes every address covered by b from a.
func subtractAddressIntervals(a, b []domain.LinuxAddressInterval) []domain.LinuxAddressInterval {
	a, b = normalizeAddressIntervals(a), normalizeAddressIntervals(b)
	result := make([]domain.LinuxAddressInterval, 0, len(a))
	for _, interval := range a {
		pieces := []domain.LinuxAddressInterval{interval}
		for _, removed := range b {
			if removed.Last.Compare(interval.First) < 0 || removed.First.Compare(interval.Last) > 0 {
				continue
			}
			var next []domain.LinuxAddressInterval
			for _, piece := range pieces {
				if removed.Last.Compare(piece.First) < 0 || removed.First.Compare(piece.Last) > 0 {
					next = append(next, piece)
					continue
				}
				if piece.First.Compare(removed.First) < 0 {
					next = append(next, domain.LinuxAddressInterval{First: piece.First, Last: removed.First.Prev()})
				}
				if piece.Last.Compare(removed.Last) > 0 {
					next = append(next, domain.LinuxAddressInterval{First: removed.Last.Next(), Last: piece.Last})
				}
			}
			pieces = next
		}
		result = append(result, pieces...)
	}
	return result
}

// prefixAddressIntervals converts canonical prefixes into their intervals.
func prefixAddressIntervals(prefixes []netip.Prefix) []domain.LinuxAddressInterval {
	intervals := make([]domain.LinuxAddressInterval, 0, len(prefixes))
	for _, prefix := range prefixes {
		if !prefix.IsValid() {
			continue
		}
		intervals = append(intervals, domain.LinuxAddressInterval{First: prefix.Masked().Addr(), Last: domain.LastPrefixAddress(prefix.Masked())})
	}
	return normalizeAddressIntervals(intervals)
}

// intervalAddressPrefixes returns the minimal prefix cover of the intervals.
func intervalAddressPrefixes(intervals []domain.LinuxAddressInterval) []netip.Prefix {
	var prefixes []netip.Prefix
	for _, interval := range normalizeAddressIntervals(intervals) {
		prefixes = append(prefixes, policyRangePrefixes(interval.First, interval.Last)...)
	}
	slices.SortFunc(prefixes, netip.Prefix.Compare)
	return slices.Compact(prefixes)
}

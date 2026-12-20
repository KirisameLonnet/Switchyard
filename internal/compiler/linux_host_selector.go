package compiler

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strconv"

	"switchyard/internal/domain"
)

// A policy group is one routed flow's approved ordered candidate list. Its
// selector is a verdict map keyed by a constant whose single element names the
// candidate chain, so a switch rewrites that element and never recompiles.
const (
	linuxSelectorPrefix = "swy_sel_"
	linuxSelectorGroup  = "swy_g_"
	linuxSelectorChain  = "swy_c_"
	linuxSelectorKey    = 0
)

const maxLinuxSelectorCandidates = domain.MaxLinuxRoutedEgresses

// hostSelectorID derives a native-name-safe identity from the ordered candidate
// egress tuple. The family keeps IPv4 and IPv6 groups distinct.
func hostSelectorID(egresses []string, bits int) string {
	raw := []byte{byte(bits)}
	for _, id := range egresses {
		raw = append(raw, byte(len(id)))
		raw = append(raw, id...)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

func LinuxSelectorMapName(id string) string   { return linuxSelectorPrefix + id }
func LinuxSelectorGroupName(id string) string { return linuxSelectorGroup + id }
func LinuxSelectorChainName(id string, position domain.SelectorPosition) string {
	return linuxSelectorChain + id + "_" + strconv.FormatUint(uint64(position), 10)
}

// hostSelectorPicks returns the approved ordered candidates of one routed flow
// with the position that keeps today's selection: the first available
// candidate. Every approved candidate stays selectable so a later local switch
// needs no recompile.
func hostSelectorPicks(flow hostRouteFlow, egresses []hostEgressCapability) (domain.LinuxSelectorGroup, bool, error) {
	choices := flow.approved
	if len(choices) == 0 {
		choices = append([]string{flow.egress}, flow.alternatives...)
	}
	if len(choices) < 2 {
		return domain.LinuxSelectorGroup{}, false, nil
	}
	if len(choices) > maxLinuxSelectorCandidates {
		return domain.LinuxSelectorGroup{}, false, hostRouteUnsupported("intent.rules."+flow.rule, "the policy group exceeds the approved candidate limit")
	}
	bits := flow.source.BitLen()
	family := domain.PathIPv4
	if bits == 128 {
		family = domain.PathIPv6
	}
	seen := make(map[string]bool, len(choices))
	group := domain.LinuxSelectorGroup{ID: hostSelectorID(choices, bits), Family: family}
	initial, found := domain.SelectorPosition(0), false
	for index, target := range choices {
		if seen[target] {
			return domain.LinuxSelectorGroup{}, false, hostRouteUnsupported("intent.rules."+flow.rule, "the policy group repeats a candidate egress")
		}
		seen[target] = true
		cap, ok := scopedHostEgress(egresses, target, bits)
		if !ok {
			return domain.LinuxSelectorGroup{}, false, CompileDiagnostic{Code: "unsupported-capability", Field: "capabilities.nodes.egresses",
				Details: "no leased egress for an approved candidate"}
		}
		if cap.State == hostEgressUnknown {
			return domain.LinuxSelectorGroup{}, false, CompileDiagnostic{Code: "unknown-egress", Field: "intent.rules." + flow.rule,
				Details: "the selected scope has no definite availability for egress " + target}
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
		// Every candidate is unavailable: no route and no element, so the
		// managed block stays in force and never falls back to main.
		return domain.LinuxSelectorGroup{}, false, nil
	}
	group.Initial = initial
	return group, true, nil
}

// applyHostSelectors narrows each flow to the candidate its group's initial
// position names and returns the published groups. A flow whose whole group is
// unavailable produces no route, so only the managed block covers its source.
// Lowering, verification and rendering all share this one resolution.
func applyHostSelectors(flows []hostRouteFlow, egresses []hostEgressCapability) ([]hostRouteFlow, []domain.LinuxSelectorGroup, []domain.LinuxUnavailableEgress, error) {
	selected := make([]hostRouteFlow, 0, len(flows))
	groups := make(map[string]domain.LinuxSelectorGroup)
	var order []string
	for _, flow := range flows {
		group, found, err := hostSelectorPicks(flow, egresses)
		if err != nil {
			return nil, nil, nil, err
		}
		if !found {
			continue
		}
		if previous, exists := groups[group.ID]; exists {
			if !reflect.DeepEqual(previous, group) {
				return nil, nil, nil, CompileDiagnostic{Code: "ambiguous-identity", Field: "intent.rules." + flow.rule,
					Details: "one policy group resolves to different approved candidates"}
			}
		} else {
			groups[group.ID] = group
			order = append(order, group.ID)
		}
		flow.egress = group.Candidates[group.Initial].EgressID
		flow.alternatives = nil
		selected = append(selected, flow)
	}
	slices.Sort(order)
	published := make([]domain.LinuxSelectorGroup, 0, len(order))
	preinstalled := make(map[[2]string]bool, len(order))
	for _, id := range order {
		published = append(published, groups[id])
		for _, candidate := range groups[id].Candidates {
			preinstalled[[2]string{candidate.EgressID, strconv.Itoa(groups[id].Bits())}] = true
		}
	}
	// A candidate the version preinstalled but the node cannot reach keeps the
	// empty-table proof the existing inspection verifies, so a switch onto it
	// fails closed instead of leaking through an unexamined table.
	var blocked []domain.LinuxUnavailableEgress
	for _, egress := range egresses {
		if !preinstalled[[2]string{egress.ID, strconv.Itoa(egress.familyBits())}] || egress.State != hostEgressUnavailable {
			continue
		}
		blocked = append(blocked, egress.unavailable())
	}
	return selected, published, blocked, nil
}

// validLinuxSelector proves a published group is complete and internally
// consistent. Initial always names an available candidate.
func validLinuxSelector(group domain.LinuxSelectorGroup, bits int) bool {
	if len(group.ID) != 16 || !validSelectorID(group.ID) || len(group.Candidates) < 2 ||
		len(group.Candidates) > maxLinuxSelectorCandidates || !group.Initial.ValidFor(len(group.Candidates)) {
		return false
	}
	if group.Bits() != bits {
		return false
	}
	mask, _ := group.LinuxSelectorMarks()
	if mask == 0 {
		return false
	}
	for index, candidate := range group.Candidates {
		if candidate.Position != domain.SelectorPosition(index) || !validPlanID(candidate.EgressID) || !validPlanID(candidate.LeaseID) ||
			!validLinuxInterface(candidate.Interface) || candidate.Mask != mask ||
			candidate.Mark == 0 || candidate.Mark&^candidate.Mask != 0 ||
			candidate.Table == 0 || candidate.Table == 253 || candidate.Table == 254 || candidate.Table == 255 {
			return false
		}
		if candidate.DeviceRoute {
			if candidate.Gateway.IsValid() || candidate.WireGuard != nil {
				return false
			}
		} else if candidate.WireGuard == nil {
			if !validAddress(candidate.Gateway) || !candidate.Gateway.IsGlobalUnicast() || candidate.Gateway.BitLen() != bits {
				return false
			}
		} else if candidate.Gateway.IsValid() || !candidate.WireGuard.Valid() ||
			candidate.WireGuard.Interface != candidate.Interface {
			return false
		}
		// Candidates are alternatives of one group, so their marks share the
		// group mask. Distinct mark values keep a restored conntrack mark
		// attributable to exactly one candidate.
		for _, previous := range group.Candidates[:index] {
			if previous.EgressID == candidate.EgressID || previous.LeaseID == candidate.LeaseID ||
				previous.Table == candidate.Table || previous.Mark == candidate.Mark {
				return false
			}
		}
	}
	return true
}

func validSelectorID(id string) bool {
	for _, ch := range id {
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') {
			return false
		}
	}
	return true
}

// LinuxSelectorGroupOf returns the published group with the given identity.
func LinuxSelectorGroupOf(program domain.LinuxRoutedProgram, id string) (domain.LinuxSelectorGroup, bool) {
	index := slices.IndexFunc(program.Selectors, func(group domain.LinuxSelectorGroup) bool { return group.ID == id })
	if index < 0 {
		return domain.LinuxSelectorGroup{}, false
	}
	return program.Selectors[index], true
}

// LinuxSelectorValid proves every published selector group of a program.
func LinuxSelectorValid(program domain.LinuxRoutedProgram) bool {
	for index, group := range program.Selectors {
		if !validLinuxSelector(group, group.Bits()) ||
			slices.ContainsFunc(program.Selectors[:index], func(previous domain.LinuxSelectorGroup) bool { return previous.ID == group.ID }) {
			return false
		}
	}
	return true
}

// SelectorOf returns the group that owns one route.
func SelectorOf(program domain.LinuxRoutedProgram, route domain.LinuxRouteSelection) (domain.LinuxSelectorGroup, bool) {
	if route.SelectorID == "" {
		return domain.LinuxSelectorGroup{}, false
	}
	return LinuxSelectorGroupOf(program, route.SelectorID)
}

// selectorID returns the group identity of a flow's published candidates, or
// empty when the flow is fixed by the published version.
func selectorID(groups []domain.LinuxSelectorGroup, flow hostRouteFlow) string {
	choices := flow.approved
	if len(choices) == 0 {
		choices = append([]string{flow.egress}, flow.alternatives...)
	}
	if len(choices) < 2 {
		return ""
	}
	id := hostSelectorID(choices, flow.source.BitLen())
	// A legacy version resolves its choice without publishing a group, so the
	// route must stay fixed even though the policy once listed alternatives.
	if !slices.ContainsFunc(groups, func(group domain.LinuxSelectorGroup) bool { return group.ID == id }) {
		return ""
	}
	return id
}

// supportsHostSelectors reports whether a plan schema resolves policy groups
// into local selector elements.
func supportsHostSelectors(planSchema string) bool {
	return planSchema == LinuxSelectorPlanSchema
}

// selectorDefinitions returns the nft operations that install one published
// group's chains and rules, and its verdict map. The map element is separate so
// a reinstall can preserve a locally approved switch.
func selectorDefinitions(group domain.LinuxSelectorGroup, table string) []any {
	entries := make([]any, 0, 5*len(group.Candidates)+6)
	addChain := func(name string) {
		entries = append(entries,
			map[string]any{"add": map[string]any{"chain": map[string]any{"family": "inet", "table": table, "name": name}}},
			map[string]any{"flush": map[string]any{"chain": map[string]any{"family": "inet", "table": table, "name": name}}})
	}
	addChain(LinuxSelectorGroupName(group.ID))
	for _, candidate := range group.Candidates {
		addChain(LinuxSelectorChainName(group.ID, candidate.Position))
	}
	entries = append(entries,
		map[string]any{"add": map[string]any{"map": map[string]any{"family": "inet", "table": table,
			"name": LinuxSelectorMapName(group.ID), "type": "mark", "map": "verdict"}}},
		map[string]any{"flush": map[string]any{"map": map[string]any{"family": "inet", "table": table,
			"name": LinuxSelectorMapName(group.ID)}}})
	mark := routeMeta("mark")
	mask, _ := group.LinuxSelectorMarks()
	ctMark := map[string]any{"ct": map[string]string{"key": "mark"}}
	// The verdict map and the block are separate rules. In one rule the
	// kernel skips the trailing drop when the map has no element, which would
	// let an all-unavailable group leak through instead of blocking.
	groupChain := domain.LinuxRouteChain{Table: table, Chain: LinuxSelectorGroupName(group.ID)}
	for _, candidate := range group.Candidates {
		entries = append(entries, addRouteRule(groupChain, []any{
			routeMatch("==", routeBinary("&", ctMark, mask), candidate.Mark),
			map[string]any{"mangle": map[string]any{"key": mark,
				"value": routeBinary("|", routeBinary("&", mark, ^mask), candidate.Mark)}},
			map[string]any{"return": nil},
		}))
	}
	for _, expressions := range [][]any{
		{
			map[string]any{"vmap": map[string]any{"key": routeBinary("&", mark, 0), "data": "@" + LinuxSelectorMapName(group.ID)}},
		},
		{map[string]any{"drop": nil}},
	} {
		entries = append(entries, addRouteRule(groupChain, expressions))
	}
	for _, candidate := range group.Candidates {
		set := []any{map[string]any{"mangle": map[string]any{"key": mark,
			"value": routeBinary("|", routeBinary("&", mark, ^mask), candidate.Mark)}}}
		pin := []any{
			routeMatch("in", map[string]any{"ct": map[string]string{"key": "state"}}, "new"),
			map[string]any{"mangle": map[string]any{"key": ctMark,
				"value": routeBinary("|", routeBinary("&", ctMark, ^mask), candidate.Mark)}},
			map[string]any{"return": nil},
		}
		chain := domain.LinuxRouteChain{Table: table, Chain: LinuxSelectorChainName(group.ID, candidate.Position)}
		entries = append(entries, addRouteRule(chain, set))
		entries = append(entries, addRouteRule(chain, pin))
	}
	return entries
}

// LinuxSelectorInitialElement is the element that publishes one approved
// candidate position. A fresh install uses the group's initial position; a
// reinstall may pass the position the dataplane already selected.
func LinuxSelectorInitialElement(group domain.LinuxSelectorGroup, table string, position domain.SelectorPosition) []any {
	candidate, ok := group.CandidateOf(position)
	if !ok {
		candidate, _ = group.CandidateOf(group.Initial)
	}
	return selectorElement(LinuxSelectorChainName(group.ID, candidate.Position), group, table)
}

// LinuxSelectorJSON renders the complete native definition of one group. The
// structure is idempotent, so a node may reinstall a version repeatedly.
func LinuxSelectorJSON(group domain.LinuxSelectorGroup, table string) ([]byte, error) {
	entries := selectorDefinitions(group, table)
	return json.Marshal(map[string]any{"nftables": append(entries, LinuxSelectorInitialElement(group, table, group.Initial)...)})
}

// LinuxSelectorSwitchJSON renders the atomic single-element switch.
func LinuxSelectorSwitchJSON(group domain.LinuxSelectorGroup, position domain.SelectorPosition, table string) ([]byte, error) {
	entries, ok := LinuxSelectorElement(group, position, table)
	if !ok {
		return nil, ErrInvalidPlan
	}
	return json.Marshal(map[string]any{"nftables": entries})
}

// LinuxSelectorText renders the group in nft protocol syntax for fw4
// fragments, where the appliance loads one text include.
func LinuxSelectorText(group domain.LinuxSelectorGroup, table string) ([]byte, error) {
	if table != "fw4" || len(group.Candidates) < 2 {
		return nil, ErrInvalidPlan
	}
	var out bytes.Buffer
	mask, _ := group.LinuxSelectorMarks()
	fmt.Fprintf(&out, "chain %s {\n", LinuxSelectorGroupName(group.ID))
	for _, candidate := range group.Candidates {
		fmt.Fprintf(&out, "\tct mark & %#x == %#x meta mark set ((meta mark & %#x) | %#x) return\n",
			mask, candidate.Mark, ^mask, candidate.Mark)
	}
	fmt.Fprintf(&out, "\tmeta mark & %#x vmap @%s\n\tdrop\n}\n", 0, LinuxSelectorMapName(group.ID))
	for _, candidate := range group.Candidates {
		fmt.Fprintf(&out, "chain %s {\n", LinuxSelectorChainName(group.ID, candidate.Position))
		fmt.Fprintf(&out, "\tmeta mark set ((meta mark & %#x) | %#x)\n", ^mask, candidate.Mark)
		fmt.Fprintf(&out, "\tct state new ct mark set ((ct mark & %#x) | %#x)\n", ^mask, candidate.Mark)
		out.WriteString("\treturn\n}\n")
	}
	fmt.Fprintf(&out, "map %s {\n\ttype mark : verdict\n\telements = { %d : goto %s }\n}\n",
		LinuxSelectorMapName(group.ID), LinuxSelectorKey, LinuxSelectorChainName(group.ID, group.Initial))
	return out.Bytes(), nil
}

// LinuxSelectorSwitchText renders the atomic text switch used by fw4.
func LinuxSelectorSwitchText(group domain.LinuxSelectorGroup, position domain.SelectorPosition) ([]byte, error) {
	candidate, ok := group.CandidateOf(position)
	if !ok {
		return nil, ErrInvalidPlan
	}
	return fmt.Appendf(nil, "delete element inet fw4 %s { %d }\nadd element inet fw4 %s { %d : goto %s }\n",
		LinuxSelectorMapName(group.ID), LinuxSelectorKey, LinuxSelectorMapName(group.ID), LinuxSelectorKey,
		LinuxSelectorChainName(group.ID, candidate.Position)), nil
}

func selectorElement(chain string, group domain.LinuxSelectorGroup, table string) []any {
	return []any{map[string]any{"add": map[string]any{"element": map[string]any{"family": "inet", "table": table,
		"name": LinuxSelectorMapName(group.ID),
		"elem": []any{[]any{LinuxSelectorKey, map[string]any{"goto": map[string]any{"target": chain}}}}}}}}
}

// LinuxSelectorElement is the atomic switch: deleting and re-adding the same
// constant key in one transaction moves every new connection of the group.
func LinuxSelectorElement(group domain.LinuxSelectorGroup, position domain.SelectorPosition, table string) ([]any, bool) {
	candidate, ok := group.CandidateOf(position)
	if !ok {
		return nil, false
	}
	entries := []any{
		map[string]any{"delete": map[string]any{"element": map[string]any{"family": "inet", "table": table,
			"name": LinuxSelectorMapName(group.ID), "elem": []any{LinuxSelectorKey}}}},
	}
	return append(entries, selectorElement(LinuxSelectorChainName(group.ID, candidate.Position), group, table)...), true
}

// routeGuardNextHop returns the forwarding next-hop guard of one candidate.
// A bounded WireGuard route compares the native next hop of the packet's own
// destination, which is the tunnel address rather than the gateway.
func routeGuardNextHop(program domain.LinuxRoutedProgram, route domain.LinuxRouteSelection, nextHop netip.Addr, dynamic bool) any {
	if !program.GuardNextHop || route.DeviceRoute {
		return nil
	}
	// A dynamic guard compares the native next hop of the packet's own
	// destination, so its family follows the route, not the tunnel address.
	family := "ip"
	if route.Destination.Is6() {
		family = "ip6"
	}
	var left any = map[string]any{"rt": map[string]string{"key": "nexthop", "family": family}}
	right := nextHop.String()
	if dynamic {
		left = routeBinary("^", routePayload(route.Destination, "daddr"), left)
		right = "0.0.0.0"
		if nextHop.Is6() {
			right = "::"
		}
	}
	return routeMatch("==", left, right)
}

// hostRoutesFollowSelectors proves each route of a selector plan is either
// fixed or bound to a published group whose initial candidate is that route's
// egress. A version never claims a switch that its own element cannot make.
func hostRoutesFollowSelectors(program domain.LinuxRoutedProgram) bool {
	used := make(map[string]bool, len(program.Selectors))
	for _, route := range program.Routes {
		if route.SelectorID == "" {
			continue
		}
		group, selected := SelectorOf(program, route)
		if !selected || group.Bits() != route.Source.BitLen() {
			return false
		}
		candidate, ok := group.CandidateOf(group.Initial)
		if !ok || candidate.EgressID != route.EgressID || candidate.LeaseID != route.EgressLeaseID ||
			candidate.Interface != route.Egress || candidate.DeviceRoute != route.DeviceRoute || candidate.Gateway != route.Gateway ||
			(candidate.WireGuard == nil) != (route.WireGuard == nil) ||
			candidate.WireGuard != nil && !reflect.DeepEqual(*candidate.WireGuard, route.WireGuard.Local) ||
			candidate.Mark != route.Mark || candidate.Mask != route.Mask || candidate.Table != route.Table {
			return false
		}
		used[group.ID] = true
	}
	return len(used) == len(program.Selectors)
}

// LinuxSelectorDefinitions returns the nft operations that install one
// published group: its chains, verdict map and initial element. LinuxSelectorElement
// is the single-element switch.
func LinuxSelectorDefinitions(group domain.LinuxSelectorGroup, table string) []map[string]any {
	raw, err := json.Marshal(selectorDefinitions(group, table))
	if err != nil {
		return nil
	}
	var result []map[string]any
	if json.Unmarshal(raw, &result) != nil {
		return nil
	}
	return result
}

// LinuxSelectorKey is the constant verdict-map key of every group. Only one
// element exists per group, so a switch replaces exactly that key.
const LinuxSelectorKey = 0

// verifyHostSelectors recomputes every group from the observed capabilities and
// the published routes. A selector plan must match exactly: candidates, their
// order, the initial position and the flows each group serves.
func verifyHostSelectors(row LinuxHostNativePlan, flows []hostRouteFlow, schema string) bool {
	program := row.Program
	if !supportsHostSelectors(schema) {
		return len(program.Selectors) == 0 && !slices.ContainsFunc(program.Routes, func(route domain.LinuxRouteSelection) bool {
			return route.SelectorID != ""
		})
	}
	expected := make(map[string]domain.LinuxSelectorGroup)
	var order []string
	for _, flow := range flows {
		group, selected, err := hostSelectorPicks(flow, row.EgressAvailability)
		if err != nil {
			return false
		}
		if !selected {
			continue
		}
		if previous, exists := expected[group.ID]; exists && !reflect.DeepEqual(previous, group) {
			return false
		}
		if _, exists := expected[group.ID]; !exists {
			order = append(order, group.ID)
		}
		expected[group.ID] = group
	}
	slices.Sort(order)
	if len(order) != len(program.Selectors) {
		return false
	}
	for index, id := range order {
		if !reflect.DeepEqual(program.Selectors[index], expected[id]) {
			return false
		}
	}
	return hostRoutesFollowSelectors(program)
}

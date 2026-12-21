package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"switchyard/internal/domain"
)

const OPNsensePolicyCapabilitiesSchema = "switchyard.opnsense-policy-capabilities.v2"
const OPNsensePolicyReleaseCompiler = "switchyard.opnsense-policy.release.v2"
const OPNsensePolicyReleaseSchema = "switchyard.opnsense-policy-plan.v2"
const MaxOPNsensePolicyRules = 4096

type OPNsensePolicyCapabilities struct {
	SchemaVersion             string                           `json:"schemaVersion"`
	Preparation               domain.OPNsensePolicyPreparation `json:"preparation"`
	EnrolledExecutionVerified bool                             `json:"enrolledExecutionVerified,omitempty"`
}

func CompileOPNsensePolicyProgram(tenant string, policy domain.Policy, model domain.OPNsensePolicyModel) (domain.OPNsensePolicyProgram, error) {
	if model.RemovalOf != "" {
		if policy.Default == nil || policy.Default.Kind != domain.ActionBlock || policy.Default.Egress != "" ||
			len(policy.Default.Alternatives) != 0 || len(policy.Rules) != 0 {
			return domain.OPNsensePolicyProgram{}, ErrInvalidPlan
		}
		return compileOPNsensePolicyRemoval(tenant, model)
	}
	return compileOPNsensePolicyProgram(tenant, model, func(_ domain.OPNsensePolicySource) domain.Policy { return policy })
}

func compileOPNsensePolicyProgram(tenant string, model domain.OPNsensePolicyModel, policyFor func(domain.OPNsensePolicySource) domain.Policy) (domain.OPNsensePolicyProgram, error) {
	var empty domain.OPNsensePolicyProgram
	scope, err := model.Scope.Canonical()
	if err != nil {
		return empty, err
	}
	model.Scope = scope
	if !validOPNsensePolicyScope(tenant, model) || model.RemovalOf != "" || len(model.Sources) == 0 || len(model.Sources) > 1024 {
		return empty, ErrInvalidPlan
	}
	exits := map[opnsensePolicyEgressKey]domain.OPNsensePolicyEgress{}
	for _, e := range model.Egresses {
		if !validPlanID(e.ID) || !validPlanID(e.Gateway.Name) || !validPlanID(e.Gateway.InterfaceKey) || !validLinuxInterface(e.Gateway.Device) || !e.Gateway.NextHop.IsValid() || e.MinimumMTU < 1280 || e.MinimumMTU > 65535 {
			return empty, ErrInvalidPlan
		}
		key := opnsensePolicyEgressKey{e.ID, e.Gateway.NextHop.BitLen()}
		if _, found := exits[key]; found {
			return empty, ErrInvalidPlan
		}
		exits[key] = e
	}
	program := domain.OPNsensePolicyProgram{SchemaVersion: domain.OPNsensePolicyVersion, Model: model, Rules: []domain.OPNsensePolicyRule{}}
	seen := map[string]bool{}
	identities := map[domain.LinuxForwardBlock]bool{}
	type fallbackKey struct{ subject, rule string }
	deferredBlocks := map[fallbackKey]bool{}
	for idx, source := range model.Sources {
		identity := domain.LinuxForwardBlock{SubjectID: source.SubjectID, Interface: source.Device, Source: source.Source}
		if !validPlanID(source.SubjectID) || !validPlanID(source.InterfaceKey) || !validLinuxInterface(source.Device) || !(routeHost(source.Source) || routedUnicastPrefix(source.Source)) || identities[identity] {
			return empty, ErrInvalidPlan
		}
		for _, prior := range model.Sources[:idx] {
			if OPNsensePolicySourcesOverlap(prior, source) {
				return empty, ErrInvalidPlan
			}
		}
		identities[identity] = true
		policy := policyFor(source)
		if policy.Default == nil {
			return empty, ErrInvalidPlan
		}
		// A policy holding one large destination list keeps its rule order,
		// protocols, ports and source predicates; only a large destination
		// becomes a PF table. PF evaluates rows in order and stops at the
		// first match.
		if addressClassSetRequired(policy, len(model.Sources)) {
			if err := appendOPNsensePolicyTables(&program, source, policy, scope, exits, &seen); err != nil {
				return empty, err
			}
			continue
		}
		classes, err := ClassifyPolicyTraffic(policy, source.Source)
		if err != nil {
			return empty, err
		}
		sourceLast := domain.LastPrefixAddress(source.Source)
		for first := 0; first < len(classes); {
			last := first + 1
			for last < len(classes) && classes[last].Destination == classes[first].Destination && classes[last].Source == classes[first].Source {
				last++
			}
			group := classes[first:last]
			if group[0].Source.First != source.Source.Addr() || group[0].Source.Last != sourceLast {
				return empty, hostRouteUnsupported("intent.rules", "a source predicate partially overlaps a CIDR role source")
			}
			merged := true
			for _, c := range group {
				if c.Action == nil {
					return empty, hostRouteUnsupported("intent", c.Diagnostic)
				}
				merged = merged && c.RuleID == group[0].RuleID && reflect.DeepEqual(c.Action, group[0].Action)
			}
			appendClass := func(class PolicyTrafficClass, protocol *uint8, ports *domain.PortRange) error {
				action := class.Action
				if action.Kind != domain.ActionBlock && action.Kind != domain.ActionRoute {
					return ErrInvalidPlan
				}
				excluded := append(slices.Clone(scope.InternalDestinations), scope.ManagementDestinations...)
				for _, allowed := range scope.InternetDestinations {
					if allowed.Addr().BitLen() != class.Destination.First.BitLen() {
						continue
					}
					a, b := class.Destination.First, class.Destination.Last
					if allowed.Addr().Compare(a) > 0 {
						a = allowed.Addr()
					}
					if end := domain.LastPrefixAddress(allowed); end.Compare(b) < 0 {
						b = end
					}
					if a.Compare(b) > 0 {
						continue
					}
					for _, interval := range domain.SplitLinuxUnicastRange(a, b, excluded...) {
						// An ordered candidate list is preinstalled as one row
						// per candidate. Exactly one row is enabled, so PF holds
						// every approved route-to and a switch is a single
						// vendor-model commit rather than a recompile.
						group, selects, err := pfSelectorGroup(class.RuleID, *action, exits, source.Source.Addr().BitLen())
						if err != nil {
							return err
						}
						var candidates []domain.OPNsensePolicyEgress
						switch {
						case selects:
							for _, candidate := range group.Candidates {
								e, ok := exits[opnsensePolicyEgressKey{candidate.EgressID, source.Source.Addr().BitLen()}]
								if !ok {
									return ErrInvalidPlan
								}
								candidates = append(candidates, e)
							}
						case action.Kind == domain.ActionRoute:
							e, ok := exits[opnsensePolicyEgressKey{action.Egress, source.Source.Addr().BitLen()}]
							if !ok {
								return ErrInvalidPlan
							}
							candidates = append(candidates, e)
						default:
							candidates = append(candidates, domain.OPNsensePolicyEgress{})
						}
						for _, destination := range policyRangePrefixes(interval.First, interval.Last) {
							for index, candidate := range candidates {
								var gateway *domain.OPNsenseGateway
								if action.Kind == domain.ActionRoute {
									g := candidate.Gateway
									gateway = &g
								}
								rule := domain.OPNsensePolicyRule{SubjectID: source.SubjectID, RuleID: class.RuleID, InterfaceKey: source.InterfaceKey, Device: source.Device, Source: source.Source, Destinations: []netip.Prefix{destination}, Protocol: protocol, Ports: ports, Action: action.Kind, EgressID: candidate.ID, Gateway: gateway}
								if selects {
									position := uint32(index)
									rule.SelectorID, rule.CandidatePosition = group.ID, &position
									rule.Disabled = domain.SelectorPosition(index) != group.Initial
								}
								encoded, _ := json.Marshal(rule)
								sum := sha256.Sum256(append([]byte("switchyard/pf-policy/v2/"+model.Lease.ID+"\x00"), encoded...))
								sum[6] = (sum[6] & 15) | 0x50
								sum[8] = (sum[8] & 63) | 0x80
								id := hex.EncodeToString(sum[:16])
								rule.UUID = id[:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:]
								if seen[rule.UUID] {
									return ErrInvalidPlan
								}
								seen[rule.UUID] = true
								program.Rules = append(program.Rules, rule)
								if len(program.Rules) > MaxOPNsensePolicyRules {
									return ErrPolicyClassLimit
								}
							}
						}
					}
				}
				return nil
			}
			if merged {
				if err := appendClass(group[0], nil, nil); err != nil {
					return empty, err
				}
			} else {
				// PF cannot spell protocol zero as an exact match. Emit
				// its blocking class after all disjoint exceptions. A
				// projected device default has an ordinary rule ID.
				fallback := slices.IndexFunc(group, func(c PolicyTrafficClass) bool {
					return c.Action.Kind == domain.ActionBlock && slices.Contains(c.Protocols, 0)
				})
				for _, c := range group {
					if fallback >= 0 && c.RuleID == group[fallback].RuleID && c.Action.Kind == domain.ActionBlock {
						continue
					}
					for _, protocol := range c.Protocols {
						p := uint8(protocol)
						if err := appendClass(c, &p, c.Ports); err != nil {
							return empty, err
						}
					}
				}
				if fallback >= 0 {
					if err := appendClass(group[fallback], nil, nil); err != nil {
						return empty, err
					}
					deferredBlocks[fallbackKey{source.SubjectID, group[fallback].RuleID}] = true
				}
			}
			first = last
		}
	}
	if len(program.Rules) == 0 {
		return empty, ErrInvalidPlan
	}
	program.Rules = coalesceOPNsensePolicyRules(program.Model.Lease.ID, program.Rules)
	if len(deferredBlocks) != 0 {
		// Coalescing can place a fallback block at the position of an earlier
		// disjoint prefix. Keep any resulting catch-all after its exceptions.
		slices.SortStableFunc(program.Rules, func(a, b domain.OPNsensePolicyRule) int {
			deferred := func(r domain.OPNsensePolicyRule) bool {
				return r.Action == domain.ActionBlock && r.Protocol == nil && deferredBlocks[fallbackKey{r.SubjectID, r.RuleID}]
			}
			switch {
			case deferred(a) == deferred(b):
				return 0
			case deferred(a):
				return 1
			default:
				return -1
			}
		})
	}
	return program, nil
}

type opnsensePolicyEgressKey struct {
	id     string
	family int
}

// pfSelectorGroup resolves a rule's ordered candidate list into one published
// group. A single choice stays a fixed row; two or more preinstall every
// candidate, exactly as the Linux and OpenWrt paths do. PF has no verdict map,
// so the group identity lives in the rows and the selected position is the
// only enabled row.
func pfSelectorGroup(rule string, action domain.Action, exits map[opnsensePolicyEgressKey]domain.OPNsensePolicyEgress,
	bits int,
) (domain.LinuxSelectorGroup, bool, error) {
	key := rule
	if key == "" {
		key = "default"
	}
	choices := append([]string{action.Egress}, action.Alternatives...)
	if action.Kind != domain.ActionRoute || len(choices) < 2 {
		return domain.LinuxSelectorGroup{}, false, nil
	}
	if len(choices) > maxLinuxSelectorCandidates {
		return domain.LinuxSelectorGroup{}, false, hostRouteUnsupported("intent.rules."+key, "the policy group exceeds the approved candidate limit")
	}
	family := domain.PathIPv4
	if bits == 128 {
		family = domain.PathIPv6
	}
	seen := make(map[string]bool, len(choices))
	group := domain.LinuxSelectorGroup{ID: hostSelectorID(choices, bits), Family: family}
	for index, target := range choices {
		if seen[target] {
			return domain.LinuxSelectorGroup{}, false, hostRouteUnsupported("intent.rules."+key, "the policy group repeats a candidate egress")
		}
		seen[target] = true
		exit, ok := exits[opnsensePolicyEgressKey{target, bits}]
		if !ok {
			return domain.LinuxSelectorGroup{}, false, hostRouteUnsupported("intent.rules."+key, "an egress choice is absent from the verified OPNsense model")
		}
		group.Candidates = append(group.Candidates, domain.LinuxSelectorCandidate{Position: domain.SelectorPosition(index),
			EgressID: exit.ID, Interface: exit.Gateway.Device, Gateway: exit.Gateway.NextHop})
	}
	// PF has no per-candidate availability proof in this model, so the
	// published version starts on the operator's leading candidate.
	group.Initial = 0
	return group, true, nil
}

func policyRangePrefixes(first, last netip.Addr) []netip.Prefix {
	result := []netip.Prefix{}
	for first.IsValid() && first.Compare(last) <= 0 {
		chosen := netip.PrefixFrom(first, first.BitLen())
		for bits := first.BitLen() - 1; bits >= 0; bits-- {
			p := netip.PrefixFrom(first, bits).Masked()
			if p.Addr() != first || domain.LastPrefixAddress(p).Compare(last) > 0 {
				break
			}
			chosen = p
		}
		result = append(result, chosen)
		end := domain.LastPrefixAddress(chosen)
		if end == last {
			break
		}
		first = end.Next()
	}
	return result
}

// OPNsensePolicyRows is exactly the supported automation-model leaf set. The
// configd helper validates the vendor model and copies only this owned group.
func OPNsensePolicyRows(program domain.OPNsensePolicyProgram) []map[string]string {
	rows := make([]map[string]string, 0, len(program.Rules))
	for _, row := range opnsensePolicyPhysicalRows(program) {
		r := row.rule
		protocol := "any"
		if r.Protocol != nil {
			protocol = strconv.Itoa(int(*r.Protocol))
			if *r.Protocol == 6 {
				protocol = "TCP"
			} else if *r.Protocol == 17 {
				protocol = "UDP"
			}
		}
		family := "inet"
		if r.Source.Addr().Is6() {
			family = "inet6"
		}
		action := "block"
		gateway := ""
		state := "none"
		if r.Action == domain.ActionRoute {
			action = "pass"
			gateway = r.Gateway.Name
			state = "keep"
		}
		ports := ""
		if r.Ports != nil {
			ports = strconv.Itoa(int(r.Ports.First))
			if r.Ports.Last != r.Ports.First {
				ports += ":" + strconv.Itoa(int(r.Ports.Last))
			}
		}
		enabled := "1"
		if r.Disabled {
			// A preinstalled candidate that is not currently selected stays in
			// the vendor model but PF never loads it.
			enabled = "0"
		}
		fields := map[string]string{"uuid": r.UUID, "description": "switchyard:" + program.Model.Lease.ID + ":policy", "sequence": strconv.Itoa(int(program.Model.Lease.Sequence) + len(rows)), "enabled": enabled, "action": action, "quick": "1", "interface": r.InterfaceKey, "interfacenot": "0", "direction": "in", "ipprotocol": family, "protocol": protocol, "source_net": r.Source.String(), "source_not": "0", "source_port": "", "destination_net": policyDestinationNet(r), "destination_not": "0", "destination_port": ports, "gateway": gateway, "statetype": state}
		if row.tag != "" {
			fields["quick"] = "0"
			fields["tag"] = row.tag
		}
		if row.tagged != "" {
			fields["destination_net"] = r.DNSAlias
			fields["tagged"] = row.tagged
		}
		rows = append(rows, fields)
	}
	return rows
}

func RenderOPNsensePolicy(program domain.OPNsensePolicyProgram) []byte {
	var out strings.Builder
	// PF rejects a rule that references an undeclared table. Declarations are
	// emitted first and carry the complete member list, so `pfctl -T replace`
	// is never needed for a first installation.
	out.WriteString(RenderOPNsenseTableDeclarations(program))
	for _, row := range opnsensePolicyPhysicalRows(program) {
		r := row.rule
		if len(r.Destinations) == 0 || r.Action != domain.ActionBlock && r.Action != domain.ActionRoute || r.Action == domain.ActionRoute && r.Gateway == nil ||
			row.tagged != "" && (!validOPNsenseDNSAlias(r.DNSAlias) || r.Action != domain.ActionRoute) {
			return nil
		}
		// PF only loads enabled rows. A disabled preinstalled candidate and its
		// DNS guard stay out of the rendered ruleset, so the readback proves
		// exactly what PF evaluates.
		if r.Disabled || row.tag != "" && row.disabled {
			continue
		}
		family := "inet"
		if r.Source.Addr().Is6() {
			family = "inet6"
		}
		if r.Action == domain.ActionRoute {
			fmt.Fprintf(&out, "pass in quick on %s route-to (%s %s) %s", r.Device, r.Gateway.Device, r.Gateway.NextHop, family)
		} else if row.tag == "" {
			fmt.Fprintf(&out, "block drop in quick on %s %s", r.Device, family)
		} else {
			fmt.Fprintf(&out, "block drop in on %s %s", r.Device, family)
		}
		if r.Protocol != nil {
			fmt.Fprintf(&out, " proto %d", *r.Protocol)
		}
		var destination string
		switch {
		case row.tagged != "":
			destination = "<" + r.DNSAlias + ">"
		case OPNsensePolicyRuleTableName(r) != "":
			destination = "<" + OPNsensePolicyRuleTableName(r) + ">"
		case len(r.Destinations) > 1:
			destination = "{ " + policyPrefixList(r.Destinations, ", ") + " }"
		default:
			destination = policyPrefixList(r.Destinations, ", ")
		}
		fmt.Fprintf(&out, " from %s to %s", r.Source, destination)
		if r.Ports != nil {
			if r.Ports.First == r.Ports.Last {
				fmt.Fprintf(&out, " port = %d", r.Ports.First)
			} else {
				fmt.Fprintf(&out, " port %d:%d", r.Ports.First, r.Ports.Last)
			}
		}
		if r.Action == domain.ActionRoute {
			if r.Protocol != nil && *r.Protocol == 6 {
				out.WriteString(" flags S/SA")
			}
			out.WriteString(" keep state")
		}
		if row.tag != "" {
			fmt.Fprintf(&out, " tag %s", row.tag)
		}
		if row.tagged != "" {
			fmt.Fprintf(&out, " tagged %s", row.tagged)
		}
		fmt.Fprintf(&out, " label %q\n", r.UUID)
	}
	return []byte(out.String())
}

func ValidOPNsensePolicyPreparation(p domain.OPNsensePolicyPreparation) bool {
	if p.SchemaVersion != domain.OPNsensePolicyPreparationVersion || p.Program.SchemaVersion != domain.OPNsensePolicyVersion || len(p.Program.Rules) > MaxOPNsensePolicyRules || len(p.OriginalRows) == 0 {
		return false
	}
	if p.ContinuationProtection != nil {
		if _, _, err := PFContinuationProtectionPrograms(p); err != nil {
			return false
		}
	}
	if !validOPNsenseWithdrawalPreparation(p) || !validOPNsenseDNSChange(p) || !validOPNsensePreparedDNSResolver(p) || !validOPNsenseMeshLocal(p) {
		return false
	}
	if !validOPNsensePolicyTables(p.Program) {
		return false
	}
	for _, d := range []string{p.NativeUnmanagedDigest, p.CandidateGroupDigest, p.ProtectionGroupDigest, p.GroupBeforeDigest, p.ExternalModelDigest, p.NativeBeforeDigest, p.NativeCandidateDigest, p.PathDigest} {
		if !validPathDigest(d) {
			return false
		}
	}
	if p.NativeBaselineDigest != "" && !validPathDigest(p.NativeBaselineDigest) {
		return false
	}
	if p.Program.Model.RemovalOf != "" {
		return validOPNsensePolicyRemovalPreparation(p)
	}
	rendered := RenderOPNsensePolicy(p.Program)
	return p.Removal == nil && len(rendered) != 0 && p.NativeCandidateDigest == policyDigest(rendered)
}

func OPNsensePolicyBlockingProgram(p domain.OPNsensePolicyProgram) (domain.OPNsensePolicyProgram, error) {
	block := domain.Action{Kind: domain.ActionBlock}
	return CompileOPNsensePolicyProgram(p.Model.TenantID, domain.Policy{Default: &block}, p.Model)
}

func policyPrefixList(prefixes []netip.Prefix, separator string) string {
	values := make([]string, len(prefixes))
	for i, p := range prefixes {
		values[i] = p.String()
	}
	return strings.Join(values, separator)
}

// OPNsensePolicySelectorGroups returns every published policy group of one
// program in deterministic order. It is the interface a health orchestrator
// uses to enumerate switchable groups without recompiling.
func OPNsensePolicySelectorGroups(program domain.OPNsensePolicyProgram) []domain.LinuxSelectorGroup {
	groups := make(map[string]domain.LinuxSelectorGroup)
	var order []string
	for _, rule := range program.Rules {
		if rule.SelectorID == "" || rule.CandidatePosition == nil {
			continue
		}
		group, exists := groups[rule.SelectorID]
		if !exists {
			group = domain.LinuxSelectorGroup{ID: rule.SelectorID}
			if rule.Source.Addr().Is6() {
				group.Family = domain.PathIPv6
			} else {
				group.Family = domain.PathIPv4
			}
			order = append(order, rule.SelectorID)
		}
		position := domain.SelectorPosition(*rule.CandidatePosition)
		if _, known := group.CandidateOf(position); known {
			continue
		}
		candidate := domain.LinuxSelectorCandidate{Position: position, EgressID: rule.EgressID, Interface: rule.Device}
		if rule.Gateway != nil {
			candidate.Gateway = rule.Gateway.NextHop
			candidate.Interface = rule.Gateway.Device
		}
		group.Candidates = append(group.Candidates, candidate)
		groups[rule.SelectorID] = group
	}
	slices.Sort(order)
	result := make([]domain.LinuxSelectorGroup, 0, len(order))
	for _, id := range order {
		group := groups[id]
		slices.SortFunc(group.Candidates, func(a, b domain.LinuxSelectorCandidate) int {
			return int(a.Position) - int(b.Position)
		})
		result = append(result, group)
	}
	return result
}

// OPNsensePolicySelectorPosition reports the enabled position of one group.
func OPNsensePolicySelectorPosition(program domain.OPNsensePolicyProgram, selectorID string) (domain.SelectorPosition, bool) {
	for _, rule := range program.Rules {
		if rule.SelectorID == selectorID && rule.CandidatePosition != nil && !rule.Disabled {
			return domain.SelectorPosition(*rule.CandidatePosition), true
		}
	}
	return 0, false
}

// SelectOPNsensePolicyPosition returns a copy of the program with exactly one
// candidate of one group enabled. It never changes the candidate set, so a
// switch needs no recompile and cannot introduce an unapproved egress. The
// copy is what the native write path persists; the caller keeps the version.
func SelectOPNsensePolicyPosition(program domain.OPNsensePolicyProgram, selectorID string, position domain.SelectorPosition) (domain.OPNsensePolicyProgram, error) {
	group, ok := SelectorGroupOfOPNsense(program, selectorID)
	if !ok {
		return domain.OPNsensePolicyProgram{}, ErrInvalidPlan
	}
	if _, ok := group.CandidateOf(position); !ok {
		return domain.OPNsensePolicyProgram{}, ErrInvalidPlan
	}
	result := program
	result.Rules = slices.Clone(program.Rules)
	seen := false
	for index := range result.Rules {
		rule := &result.Rules[index]
		if rule.SelectorID != selectorID || rule.CandidatePosition == nil {
			continue
		}
		rule.Disabled = domain.SelectorPosition(*rule.CandidatePosition) != position
		seen = true
	}
	if !seen {
		return domain.OPNsensePolicyProgram{}, ErrInvalidPlan
	}
	if len(RenderOPNsensePolicy(result)) == 0 {
		return domain.OPNsensePolicyProgram{}, ErrInvalidPlan
	}
	return result, nil
}

// SelectorGroupOfOPNsense returns one published group by identity.
func SelectorGroupOfOPNsense(program domain.OPNsensePolicyProgram, selectorID string) (domain.LinuxSelectorGroup, bool) {
	for _, group := range OPNsensePolicySelectorGroups(program) {
		if group.ID == selectorID {
			return group, true
		}
	}
	return domain.LinuxSelectorGroup{}, false
}

// policyDestinationNet is the automation-model destination field. OPNsense
// stores a PF table reference as the bare alias name, matching its native alias
// model; the rendered rule text wraps it in angle brackets.
func policyDestinationNet(rule domain.OPNsensePolicyRule) string {
	if table := OPNsensePolicyRuleTableName(rule); table != "" {
		return table
	}
	return policyPrefixList(rule.Destinations, ",")
}

func coalesceOPNsensePolicyRules(lease string, rules []domain.OPNsensePolicyRule) []domain.OPNsensePolicyRule {
	result := []domain.OPNsensePolicyRule{}
	positions := map[string]int{}
	for _, r := range rules {
		destinations := r.Destinations
		r.UUID = ""
		r.Destinations = nil
		raw, _ := json.Marshal(r)
		key := string(raw)
		if i, found := positions[key]; found {
			result[i].Destinations = append(result[i].Destinations, destinations...)
		} else {
			positions[key] = len(result)
			r.Destinations = destinations
			result = append(result, r)
		}
	}
	for i := range result {
		r := &result[i]
		slices.SortFunc(r.Destinations, func(a, b netip.Prefix) int {
			if n := a.Addr().Compare(b.Addr()); n != 0 {
				return n
			}
			return a.Bits() - b.Bits()
		})
		identity := *r
		if identity.TableBacked {
			// A table's members are not part of the row identity.
			identity.Destinations = nil
		}
		raw, _ := json.Marshal(identity)
		sum := sha256.Sum256(append([]byte("switchyard/pf-policy/v2/"+lease+"\x00"), raw...))
		sum[6] = (sum[6] & 15) | 0x50
		sum[8] = (sum[8] & 63) | 0x80
		id := hex.EncodeToString(sum[:16])
		r.UUID = id[:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:]
	}
	return result
}

// OPNsensePolicySelectorPositions returns each published group's currently
// enabled position. A group whose enablement is not exactly one approved row is
// omitted, so a caller never treats a malformed group as a choice.
func OPNsensePolicySelectorPositions(program domain.OPNsensePolicyProgram) map[string]domain.SelectorPosition {
	positions := make(map[string]domain.SelectorPosition)
	enabled := make(map[string]int)
	for _, rule := range program.Rules {
		if rule.SelectorID == "" || rule.CandidatePosition == nil || rule.Disabled {
			continue
		}
		enabled[rule.SelectorID]++
		positions[rule.SelectorID] = domain.SelectorPosition(*rule.CandidatePosition)
	}
	for group, count := range enabled {
		if count != 1 {
			delete(positions, group)
		}
	}
	return positions
}

// MergeOPNsenseSelectorPositions returns the program with each listed position
// enabled. It only flips enablement inside the published candidate set, so a
// stale or foreign position is refused instead of enabling an unapproved
// egress. A group missing from the map keeps its current enablement.
func MergeOPNsenseSelectorPositions(program domain.OPNsensePolicyProgram,
	positions map[string]domain.SelectorPosition,
) (domain.OPNsensePolicyProgram, bool) {
	merged := program
	for groupID, position := range positions {
		next, err := SelectOPNsensePolicyPosition(merged, groupID, position)
		if err != nil {
			return domain.OPNsensePolicyProgram{}, false
		}
		merged = next
	}
	return merged, len(RenderOPNsensePolicy(merged)) != 0
}

// MergeOPNsenseApprovedSelection returns the published program with each group
// set to the position the appliance currently enables. It accepts only a
// selection the published version could itself have produced: the same owned
// row set, every row outside a group unchanged, and exactly one enabled
// approved candidate per group. Anything else is native drift and is refused,
// so a replay never adopts foreign configuration and never resets an authorized
// local switch to the published initial position.
func MergeOPNsenseApprovedSelection(published domain.OPNsensePolicyProgram, rows []string) (domain.OPNsensePolicyProgram, bool) {
	enabled := make(map[string]bool, len(rows))
	for _, raw := range rows {
		var row struct {
			UUID    string `xml:"uuid,attr"`
			Enabled string `xml:"enabled"`
		}
		if xml.Unmarshal([]byte(raw), &row) != nil || row.UUID == "" || enabled[row.UUID] {
			return domain.OPNsensePolicyProgram{}, false
		}
		if row.Enabled != "0" && row.Enabled != "1" {
			return domain.OPNsensePolicyProgram{}, false
		}
		enabled[row.UUID] = row.Enabled == "1"
	}
	known := make(map[string]bool, len(published.Rules))
	chosen := make(map[string]domain.SelectorPosition)
	counted := make(map[string]int)
	for _, rule := range published.Rules {
		known[rule.UUID] = true
		on, observed := enabled[rule.UUID]
		if !observed {
			return domain.OPNsensePolicyProgram{}, false
		}
		if rule.SelectorID == "" || rule.CandidatePosition == nil {
			if on == rule.Disabled {
				return domain.OPNsensePolicyProgram{}, false
			}
			continue
		}
		if on {
			counted[rule.SelectorID]++
			chosen[rule.SelectorID] = domain.SelectorPosition(*rule.CandidatePosition)
		}
	}
	if anchorUUID := published.Model.Lease.AnchorUUID; anchorUUID != "" && !known[anchorUUID] {
		if on, ok := enabled[anchorUUID]; ok && !on {
			delete(enabled, anchorUUID)
		}
	}
	if len(enabled) != len(known) {
		return domain.OPNsensePolicyProgram{}, false
	}
	for _, count := range counted {
		if count != 1 {
			return domain.OPNsensePolicyProgram{}, false
		}
	}
	return MergeOPNsenseSelectorPositions(published, chosen)
}

// MergeOPNsenseAuthorizedSelection merges the enablement the appliance holds
// into the published program, but only for groups whose enabled candidate the
// node itself recorded as an authorized local switch. A differinge set is
// returned unchanged alongside merged so the caller can prove they match, and a
// group the node never authorized is refused: a manual change in the vendor UI
// is drift, never an approved selection.
func MergeOPNsenseAuthorizedSelection(published domain.OPNsensePolicyProgram, rows []string,
	authorized map[string]domain.SelectorPosition,
) (domain.OPNsensePolicyProgram, domain.OPNsensePolicyProgram, bool) {
	merged, ok := MergeOPNsenseApprovedSelection(published, rows)
	if !ok {
		return domain.OPNsensePolicyProgram{}, domain.OPNsensePolicyProgram{}, false
	}
	observed := OPNsensePolicySelectorPositions(merged)
	expected := make(map[string]domain.SelectorPosition, len(observed))
	for group, position := range observed {
		recorded, known := authorized[group]
		if !known {
			// The node never recorded a switch for this group, so only the
			// position the version itself installs is authorized.
			recorded, known = OPNsensePolicySelectorPosition(published, group)
		}
		if !known || recorded != position {
			return domain.OPNsensePolicyProgram{}, domain.OPNsensePolicyProgram{}, false
		}
		expected[group] = recorded
	}
	return merged, observedProgram(published, expected), true
}

func observedProgram(published domain.OPNsensePolicyProgram,
	authorized map[string]domain.SelectorPosition,
) domain.OPNsensePolicyProgram {
	merged, ok := MergeOPNsenseSelectorPositions(published, authorized)
	if !ok {
		return domain.OPNsensePolicyProgram{}
	}
	return merged
}

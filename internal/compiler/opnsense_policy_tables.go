package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"switchyard/internal/domain"
)

// OPNsensePolicyTablePrefix marks the PF tables a policy program owns. The
// name carries a content digest so a table is created once per exact member
// set and replaced atomically with pfctl -T replace only when its content
// changes.
const OPNsensePolicyTablePrefix = "sy_pt_"

// MaxOPNsensePolicyTables bounds the owned PF tables in one program.
const MaxOPNsensePolicyTables = 64

// opnsensePolicyTableThreshold is the per-rule destination prefix count above
// which the rule references one owned PF table instead of listing prefixes. It
// stays fixed independently of the Linux interval-set threshold so every
// smaller list keeps its existing inline rendering and stays readable as a
// plain PF rule.
const opnsensePolicyTableThreshold = 256

// OPNsensePolicyTableName derives the stable PF table name of one rule source:
// the lease, the rule and the address family. The members are not part of the
// name, so a daily list refresh keeps the table, the row and the group digest.
func OPNsensePolicyTableName(lease, rule string, bits int) string {
	digest := sha256.New()
	digest.Write([]byte("switchyard.opnsense-policy-table.v2\x00" + lease + "\x00" + rule + "\x00"))
	digest.Write([]byte{byte(bits)})
	return OPNsensePolicyTablePrefix + hex.EncodeToString(digest.Sum(nil)[:8])
}

// validOPNsensePolicyTableName accepts only compiler-derived table names.
func validOPNsensePolicyTableName(name string) bool {
	digest, found := strings.CutPrefix(name, OPNsensePolicyTablePrefix)
	if !found || len(digest) != 16 || strings.ToLower(digest) != digest {
		return false
	}
	_, err := hex.DecodeString(digest)
	return err == nil
}

// OPNsensePolicyRuleTableName is the table a rule's destination matches, or
// an empty string when the rule lists few prefixes.
func OPNsensePolicyRuleTableName(rule domain.OPNsensePolicyRule) string {
	if !rule.TableBacked || rule.DNSAlias != "" || len(rule.Destinations) == 0 {
		return ""
	}
	return rule.Table
}

// OPNsensePolicyTables lists the owned PF tables the program's rules
// reference, deduplicated by name and sorted by name so the declaration order
// is stable.
func OPNsensePolicyTables(program domain.OPNsensePolicyProgram) []domain.OPNsensePolicyTable {
	byName := map[string][]netip.Prefix{}
	for _, rule := range program.Rules {
		name := OPNsensePolicyRuleTableName(rule)
		if name == "" {
			continue
		}
		if _, ok := byName[name]; ok {
			continue
		}
		canonical, err := canonicalAddressSetPrefixes(rule.Destinations)
		if err != nil {
			continue
		}
		byName[name] = canonical
	}
	tables := make([]domain.OPNsensePolicyTable, 0, len(byName))
	for name, members := range byName {
		tables = append(tables, domain.OPNsensePolicyTable{Name: name, Members: members})
	}
	slices.SortFunc(tables, func(a, b domain.OPNsensePolicyTable) int { return strings.Compare(a.Name, b.Name) })
	return tables
}

// validOPNsensePolicyTables checks the owned table budget and every derived
// table name.
func validOPNsensePolicyTables(program domain.OPNsensePolicyProgram) bool {
	members := map[string][]netip.Prefix{}
	for _, rule := range program.Rules {
		name := OPNsensePolicyRuleTableName(rule)
		if name == "" {
			if rule.TableBacked && rule.Table != "" {
				return false
			}
			continue
		}
		canonical, err := canonicalAddressSetPrefixes(rule.Destinations)
		if err != nil || !validOPNsensePolicyTableName(name) ||
			name != OPNsensePolicyTableName(program.Model.Lease.ID, rule.RuleID, rule.Source.Addr().BitLen()) {
			return false
		}
		if previous, seen := members[name]; seen && !slices.Equal(previous, canonical) {
			return false
		}
		members[name] = canonical
	}
	return len(OPNsensePolicyTables(program)) <= MaxOPNsensePolicyTables
}

// OPNsensePolicyTableMembers is the exact member list a node sends for one
// owned PF table: canonical prefixes in strict byte order with no duplicates.
// The native alias model rejects a list that is not strictly increasing by
// byte comparison, and numeric prefix order differs from it (1.0.8.0/24 sorts
// after 1.0.32.0/19 as bytes), so the list is sorted by its wire text.
func OPNsensePolicyTableMembers(table domain.OPNsensePolicyTable) []string {
	members := make([]string, 0, len(table.Members))
	for _, member := range table.Members {
		members = append(members, member.Masked().String())
	}
	slices.Sort(members)
	return slices.Compact(members)
}

// RenderOPNsenseTableDeclarations emits the PF table declarations that must
// precede any rule that references them.
func RenderOPNsenseTableDeclarations(program domain.OPNsensePolicyProgram) string {
	var out strings.Builder
	for _, table := range OPNsensePolicyTables(program) {
		values := make([]string, 0, len(table.Members))
		for _, member := range table.Members {
			values = append(values, member.String())
		}
		fmt.Fprintf(&out, "table <%s> persist { %s }\n", table.Name, strings.Join(values, ", "))
	}
	return out.String()
}

// appendOPNsensePolicyTables lowers a policy that holds at least one large
// destination list into ordered PF rules. PF evaluates rules in order and stops
// at the first match, so each rule keeps its own protocol, port and source
// predicates and only its destination becomes a table reference.
func appendOPNsensePolicyTables(program *domain.OPNsensePolicyProgram, source domain.OPNsensePolicySource, policy domain.Policy,
	scope domain.LinuxBlockScope, exits map[opnsensePolicyEgressKey]domain.OPNsensePolicyEgress, seen *map[string]bool,
) error {
	rules, _, err := addressClassLargeRules(policy)
	if err != nil {
		return err
	}
	bits := source.Source.Addr().BitLen()
	allowed := normalizeAddressIntervals(linuxPolicyDestinations(AddressClass{
		First: minimumAddress(bits), Last: maximumAddress(bits)}, &scope))
	appendRule := func(rule domain.Rule) error {
		if rule.Action.Kind != domain.ActionRoute && rule.Action.Kind != domain.ActionBlock {
			return ErrInvalidPlan
		}
		// The role classification already narrowed this source to one host, so
		// a source predicate either admits it or excludes it entirely.
		admits, err := orderedRuleSourceAdmits(rule.Match, source.Source.Addr())
		if err != nil {
			return err
		}
		if !admits {
			return nil
		}
		destinations := allowed
		if len(rule.Match.Destinations) != 0 {
			if rule.Match.NegateDestinations {
				return hostRouteUnsupported("intent.rules."+rule.ID, "a negated destination predicate cannot be expressed in a PF table rule")
			}
			destinations = intersectAddressIntervals(prefixAddressIntervals(rule.Match.Destinations), allowed)
		}
		if len(destinations) == 0 {
			return nil
		}
		// The ordered path keeps one first-match sequence on both platforms,
		// so a block rule with protocol or port predicates is refused here
		// exactly as Linux refuses it: a destination-only exclusion cannot
		// express the narrower block, and the packet must never fall through
		// to a later rule.
		if rule.Action.Kind == domain.ActionBlock && (len(rule.Match.Protocols) != 0 || len(rule.Match.DestinationPorts) != 0) {
			return hostRouteUnsupported("intent.rules."+rule.ID,
				"a large-prefix policy supports block rules only as destination-only exclusions")
		}
		packets, err := opnsenseRulePackets(rule)
		if err != nil {
			return err
		}
		// An ordered candidate list is preinstalled as one row per candidate.
		// Exactly one row is enabled, so PF holds every approved route-to and
		// a switch is one vendor-model commit, not a recompile.
		group, selects, err := pfSelectorGroup(rule.ID, rule.Action, exits, bits)
		if err != nil {
			return err
		}
		if !selects {
			var gateway *domain.OPNsenseGateway
			if rule.Action.Kind == domain.ActionRoute {
				egress, known := exits[opnsensePolicyEgressKey{rule.Action.Egress, bits}]
				if !known {
					return ErrInvalidPlan
				}
				g := egress.Gateway
				gateway = &g
			}
			for _, packet := range packets {
				if err := appendOPNsenseTableRule(program, source, rule, destinations, packet.protocol, packet.ports,
					gateway, "", nil, false, seen); err != nil {
					return err
				}
			}
			return nil
		}
		for _, candidate := range group.Candidates {
			egress, known := exits[opnsensePolicyEgressKey{candidate.EgressID, bits}]
			if !known {
				return ErrInvalidPlan
			}
			g := egress.Gateway
			position := candidate.Position
			for _, packet := range packets {
				if err := appendOPNsenseTableRule(program, source, rule, destinations, packet.protocol, packet.ports, &g,
					group.ID, &position, position != group.Initial, seen); err != nil {
					return err
				}
			}
		}
		return nil
	}
	for _, rule := range rules {
		if err := appendRule(rule); err != nil {
			return err
		}
	}
	if policy.Default == nil {
		return ErrInvalidPlan
	}
	if policy.Default.Kind == domain.ActionBlock {
		return nil
	}
	return appendRule(domain.Rule{ID: "default", Action: *policy.Default, Match: domain.Match{}})
}

// opnsenseRulePackets splits one rule's protocol and port predicates into the
// single-protocol PF rows that express them. A list of protocols becomes one
// row per protocol, matching the Linux ordered compiler, so a policy with
// several protocols never needs to be split by hand.
func opnsenseRulePackets(rule domain.Rule) ([]opnsenseRulePacket, error) {
	match := rule.Match
	if match.NegateProtocols || match.NegateDestinationPorts {
		return nil, hostRouteUnsupported("intent.rules."+rule.ID, "a negated protocol or port predicate cannot be expressed in a PF rule")
	}
	if len(match.DestinationPorts) > 1 {
		return nil, hostRouteUnsupported("intent.rules."+rule.ID,
			"a PF rule carries one destination port range; split the rule")
	}
	if len(match.Protocols) == 0 && len(match.DestinationPorts) != 0 {
		return nil, hostRouteUnsupported("intent.rules."+rule.ID, "a destination port predicate requires an explicit TCP, UDP or SCTP protocol")
	}
	if len(match.Protocols) == 0 {
		return []opnsenseRulePacket{{}}, nil
	}
	protocols := match.Protocols
	if len(match.DestinationPorts) == 1 {
		ports := match.DestinationPorts[0]
		for _, protocol := range protocols {
			if !hasPorts(protocol) {
				return nil, hostRouteUnsupported("intent.rules."+rule.ID, "a destination port predicate requires TCP, UDP or SCTP")
			}
		}
		packets := make([]opnsenseRulePacket, 0, len(protocols))
		for _, protocol := range protocols {
			p := protocol
			range_ := ports
			packets = append(packets, opnsenseRulePacket{protocol: &p, ports: &range_})
		}
		return packets, nil
	}
	packets := make([]opnsenseRulePacket, 0, len(protocols))
	for _, protocol := range protocols {
		p := protocol
		packets = append(packets, opnsenseRulePacket{protocol: &p})
	}
	return packets, nil
}

// opnsenseRulePacket is one protocol and optional port range a PF row carries.
type opnsenseRulePacket struct {
	protocol *uint8
	ports    *domain.PortRange
}

// appendOPNsenseTableRule derives one PF row whose destination is either one
// table or a short inline list.
func appendOPNsenseTableRule(program *domain.OPNsensePolicyProgram, source domain.OPNsensePolicySource, rule domain.Rule,
	destinations []domain.LinuxAddressInterval, protocol *uint8, ports *domain.PortRange, gateway *domain.OPNsenseGateway,
	groupID string, position *domain.SelectorPosition, disabled bool, seen *map[string]bool,
) error {
	bits := source.Source.Addr().BitLen()
	prefixes := intervalAddressPrefixes(destinations)
	row := domain.OPNsensePolicyRule{SubjectID: source.SubjectID, RuleID: rule.ID, InterfaceKey: source.InterfaceKey,
		Device: source.Device, Source: source.Source, Destinations: prefixes, Protocol: protocol, Ports: ports,
		Action: rule.Action.Kind, EgressID: rule.Action.Egress, Gateway: gateway,
		TableBacked: len(prefixes) > opnsensePolicyTableThreshold}
	if position != nil {
		candidate := uint32(*position)
		row.SelectorID, row.CandidatePosition, row.Disabled = groupID, &candidate, disabled
	}
	if row.TableBacked {
		row.Table = OPNsensePolicyTableName(program.Model.Lease.ID, rule.ID, bits)
	}
	// The row identity does not cover a table's members: a member refresh
	// keeps the row UUID, the PF label and the rule group digest.
	identity := row
	if identity.TableBacked {
		identity.Destinations = nil
	}
	encoded, _ := json.Marshal(identity)
	sum := sha256.Sum256(append([]byte("switchyard/pf-policy/v2/"+program.Model.Lease.ID+"\x00"), encoded...))
	sum[6] = (sum[6] & 15) | 0x50
	sum[8] = (sum[8] & 63) | 0x80
	id := hex.EncodeToString(sum[:16])
	row.UUID = id[:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:]
	if (*seen)[row.UUID] {
		return ErrInvalidPlan
	}
	(*seen)[row.UUID] = true
	program.Rules = append(program.Rules, row)
	if len(program.Rules) > MaxOPNsensePolicyRules {
		return ErrPolicyClassLimit
	}
	return nil
}

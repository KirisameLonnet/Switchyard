package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	for _, source := range model.Sources {
		identity := domain.LinuxForwardBlock{SubjectID: source.SubjectID, Interface: source.Device, Source: source.Source}
		if !validPlanID(source.SubjectID) || !validPlanID(source.InterfaceKey) || !validLinuxInterface(source.Device) || !routeHost(source.Source) || identities[identity] {
			return empty, ErrInvalidPlan
		}
		identities[identity] = true
		policy := policyFor(source)
		if policy.Default == nil {
			return empty, ErrInvalidPlan
		}
		classes, err := ClassifyPolicyTraffic(policy, source.Source)
		if err != nil {
			return empty, err
		}
		for first := 0; first < len(classes); {
			last := first + 1
			for last < len(classes) && classes[last].Destination == classes[first].Destination && classes[last].Source == classes[first].Source {
				last++
			}
			group := classes[first:last]
			merged := true
			for _, c := range group {
				if c.Action == nil {
					return empty, hostRouteUnsupported("intent", c.Diagnostic)
				}
				merged = merged && c.RuleID == group[0].RuleID && reflect.DeepEqual(c.Action, group[0].Action)
			}
			appendClass := func(class PolicyTrafficClass, protocol *uint8, ports *domain.PortRange) error {
				action := class.Action
				if action.Kind != domain.ActionBlock && action.Kind != domain.ActionRoute || len(action.Alternatives) != 0 {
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
						var gateway *domain.OPNsenseGateway
						if action.Kind == domain.ActionRoute {
							e, ok := exits[opnsensePolicyEgressKey{action.Egress, source.Source.Addr().BitLen()}]
							if !ok {
								return ErrInvalidPlan
							}
							g := e.Gateway
							gateway = &g
						}
						for _, destination := range policyRangePrefixes(interval.First, interval.Last) {
							rule := domain.OPNsensePolicyRule{SubjectID: source.SubjectID, RuleID: class.RuleID, InterfaceKey: source.InterfaceKey, Device: source.Device, Source: source.Source, Destinations: []netip.Prefix{destination}, Protocol: protocol, Ports: ports, Action: action.Kind, EgressID: action.Egress, Gateway: gateway}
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
		fields := map[string]string{"uuid": r.UUID, "description": "switchyard:" + program.Model.Lease.ID + ":policy", "sequence": strconv.Itoa(int(program.Model.Lease.Sequence) + len(rows)), "enabled": "1", "action": action, "quick": "1", "interface": r.InterfaceKey, "interfacenot": "0", "direction": "in", "ipprotocol": family, "protocol": protocol, "source_net": r.Source.String(), "source_not": "0", "source_port": "", "destination_net": policyPrefixList(r.Destinations, ","), "destination_not": "0", "destination_port": ports, "gateway": gateway, "statetype": state}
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
	for _, row := range opnsensePolicyPhysicalRows(program) {
		r := row.rule
		if len(r.Destinations) == 0 || r.Action != domain.ActionBlock && r.Action != domain.ActionRoute || r.Action == domain.ActionRoute && r.Gateway == nil ||
			row.tagged != "" && (!validOPNsenseDNSAlias(r.DNSAlias) || r.Action != domain.ActionRoute) {
			return nil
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
		destination := policyPrefixList(r.Destinations, ", ")
		if row.tagged != "" {
			destination = "<" + r.DNSAlias + ">"
		} else if len(r.Destinations) > 1 {
			destination = "{ " + destination + " }"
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
		raw, _ := json.Marshal(*r)
		sum := sha256.Sum256(append([]byte("switchyard/pf-policy/v2/"+lease+"\x00"), raw...))
		sum[6] = (sum[6] & 15) | 0x50
		sum[8] = (sum[8] & 63) | 0x80
		id := hex.EncodeToString(sum[:16])
		r.UUID = id[:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:]
	}
	return result
}

package compiler

import (
	"net/netip"
	"slices"

	"switchyard/internal/domain"
)

// OpenWrtPolicyModel is the frozen, explicitly selected native resource model.
// Native preparation independently verifies these leases on the appliance.
type OpenWrtPolicyModel struct {
	Scope                *domain.LinuxBlockScope    `json:"scope,omitempty"`
	NodeID               string                     `json:"nodeId"`
	NamespaceID          string                     `json:"namespaceId"`
	OwnerTenant          string                     `json:"ownerTenant"`
	Distribution         string                     `json:"distribution"`
	SystemVersion        string                     `json:"systemVersion"`
	Target               string                     `json:"target"`
	NFTVersion           string                     `json:"nftVersion"`
	Lease                domain.OpenWrtForwardLease `json:"lease"`
	ForwardingBaseDigest string                     `json:"forwardingBaseSha256"`
	ClassifierBaseDigest string                     `json:"classifierBaseSha256"`
	Sources              []domain.LinuxForwardBlock `json:"sources"`
	Egresses             []OpenWrtPolicyEgress      `json:"egresses"`
	RemovalOf            string                     `json:"removalOf,omitempty"`
	DNS                  *domain.OpenWrtDNSPolicy   `json:"dns,omitempty"`
	// Capacity is the resolver and firewall capacity this node measured and
	// declared. The compiler plans only inside it.
	Capacity domain.OpenWrtDNSCapacity `json:"capacity,omitzero"`
}

type OpenWrtPolicyEgress struct {
	Family           domain.PathAddressFamily `json:"family,omitempty"`
	ID               string                   `json:"id"`
	LeaseID          string                   `json:"leaseId"`
	Interface        string                   `json:"interface"`
	Gateway          netip.Addr               `json:"gateway"`
	Mark             uint32                   `json:"mark"`
	Mask             uint32                   `json:"mask"`
	Table            uint32                   `json:"table"`
	LookupPriority   uint32                   `json:"lookupPriority"`
	TerminalPriority uint32                   `json:"terminalPriority"`
	MaxPacketBytes   uint32                   `json:"maxPacketBytes"`
}

type openWrtPolicyEgressKey struct {
	id     string
	family int
}

// CompileOpenWrtPolicyProgram partitions the actual policy, including ordered
// source/destination predicates, ports and protocols. Identical actions across
// all protocol classes merge into one address rule, retaining ICMP and other
// IP protocols instead of silently reducing a global route to TCP/UDP.
func CompileOpenWrtPolicyProgram(tenant string, policy domain.Policy, model OpenWrtPolicyModel) (domain.OpenWrtPolicyProgram, error) {
	if model.RemovalOf != "" && (policy.Default == nil || policy.Default.Kind != domain.ActionBlock || policy.Default.Egress != "" ||
		len(policy.Default.Alternatives) != 0 || len(policy.Rules) != 0) {
		return domain.OpenWrtPolicyProgram{}, ErrInvalidPlan
	}
	return compileOpenWrtPolicyProgram(tenant, model, func(_ domain.LinuxForwardBlock) domain.Policy { return policy })
}

func compileOpenWrtPolicyProgram(tenant string, model OpenWrtPolicyModel, policyFor func(domain.LinuxForwardBlock) domain.Policy) (domain.OpenWrtPolicyProgram, error) {
	var empty domain.OpenWrtPolicyProgram
	if model.Scope != nil {
		canonical, err := model.Scope.Canonical()
		if err != nil {
			return empty, err
		}
		model.Scope = &canonical
	}
	if tenant != model.OwnerTenant || !validPlanID(model.NodeID) || !validPlanID(model.NamespaceID) || !validPlanID(model.NFTVersion) ||
		!validOpenWrtBuild(model.Distribution, model.SystemVersion, model.Target) || !model.Lease.Valid() ||
		!validPathDigest(model.ForwardingBaseDigest) || !validPathDigest(model.ClassifierBaseDigest) || len(model.Egresses) > domain.MaxLinuxRoutedEgresses ||
		model.DNS != nil && model.DNS.Scope.Node.TenantID != tenant {
		return empty, ErrInvalidPlan
	}
	if model.RemovalOf != "" && (!validPathDigest(model.RemovalOf) || model.Scope == nil || len(model.Sources) != 0 || len(model.Egresses) != 0) {
		return empty, ErrInvalidPlan
	}
	chain := "swy_" + model.Lease.LeaseID
	program := domain.LinuxRoutedProgram{NodeID: model.NodeID, NamespaceID: model.NamespaceID, NFTVersion: model.NFTVersion, GuardNextHop: true,
		Forwarding:     domain.LinuxRouteChain{Table: "fw4", Chain: chain, LeaseID: model.Lease.LeaseID, BaseDigest: model.ForwardingBaseDigest},
		Prerouting:     domain.LinuxRouteChain{Table: "fw4", Chain: chain + "_cls", LeaseID: model.Lease.LeaseID + "_cls", BaseDigest: model.ClassifierBaseDigest},
		ManagedSources: slices.Clone(model.Sources), Routes: []domain.LinuxRouteSelection{}}
	egresses := map[openWrtPolicyEgressKey]OpenWrtPolicyEgress{}
	for _, egress := range model.Egresses {
		key := openWrtPolicyEgressKey{egress.ID, egress.FamilyBits()}
		if _, exists := egresses[key]; exists || !egress.validNextHop() || !validPlanID(egress.ID) || !validPlanID(egress.LeaseID) {
			return empty, ErrInvalidPlan
		}
		for _, prior := range egresses {
			if prior.FamilyBits() != egress.FamilyBits() {
				continue
			}
			if prior.Mask != egress.Mask || prior.Mark == egress.Mark || prior.Table == egress.Table ||
				prior.LookupPriority == egress.LookupPriority || prior.LookupPriority == egress.TerminalPriority || prior.TerminalPriority == egress.LookupPriority || prior.TerminalPriority == egress.TerminalPriority {
				return empty, ErrInvalidPlan
			}
		}
		egresses[key] = egress
	}
	// A policy holding one large destination list keeps its rule order,
	// protocols, ports and source predicates; only a large destination
	// becomes an interval set, and the default action is the last class.
	budget, err := routedAddressSetBudget(0)
	if err != nil {
		return empty, err
	}
	var regular []domain.LinuxForwardBlock
	for _, source := range program.ManagedSources {
		policy := policyFor(source)
		if model.DNS == nil || len(model.DNS.RuleOrder) == 0 {
			if addressClassSetRequired(policy, len(program.ManagedSources)) {
				exits := make(map[linuxDeviceEgressKey]LinuxDevicePolicyEgress, len(egresses))
				for key, egress := range egresses {
					family := domain.PathIPv4
					if egress.FamilyBits() == 128 {
						family = domain.PathIPv6
					}
					exits[linuxDeviceEgressKey{key.id, family}] = LinuxDevicePolicyEgress{
						ID: key.id, LeaseID: egress.LeaseID, Interface: egress.Interface, Family: family, Gateway: egress.Gateway,
						Slot: domain.LinuxMeshSlot{Mark: egress.Mark, Mask: egress.Mask, Table: egress.Table,
							LookupPriority: egress.LookupPriority, TerminalPriority: egress.TerminalPriority},
						MaxPacketBytes: egress.MaxPacketBytes}
				}
				// The OpenWrt program has no device-policy scope; its model
				// scope is the role's allowed destinations.
				if err := appendLinuxOrderedRoutes(&program, source, policy, model.Scope, exits, false, true, budget); err != nil {
					return empty, err
				}
				continue
			}
		}
		regular = append(regular, source)
	}
	emit := func(source domain.LinuxForwardBlock, class PolicyTrafficClass, transport *domain.LinuxRoutedTransport, protocol *uint8) error {
		return appendOpenWrtPolicyClass(&program, source, class, transport, protocol, egresses, model.Scope)
	}
	if err := forEachOpenWrtPolicyClass(regular, model.DNS, policyFor, emit); err != nil {
		return empty, err
	}
	p := domain.OpenWrtPolicyProgram{SchemaVersion: domain.OpenWrtPolicyProgramVersion, Lease: model.Lease, Routing: program, Scope: model.Scope, RemovalOf: model.RemovalOf, DNS: model.DNS}
	if err := ValidateOpenWrtPolicy(p); err != nil {
		return empty, err
	}
	return p, nil
}

func forEachOpenWrtPolicyClass(sources []domain.LinuxForwardBlock, dns *domain.OpenWrtDNSPolicy,
	policyFor func(domain.LinuxForwardBlock) domain.Policy, emit linuxPolicyClassEmitter) error {
	if dns == nil || len(dns.RuleOrder) == 0 {
		return forEachLinuxPolicyClass(sources, policyFor, emit)
	}
	if openWrtDNSRuleGroups(dns) == nil {
		return ErrInvalidPlan
	}
	bySource := make(map[domain.LinuxForwardBlock][]domain.Rule, len(sources))
	for _, source := range sources {
		policy := policyFor(source)
		rules, err := orderedPolicyRules(policy)
		if err != nil || policy.Default.Kind != domain.ActionBlock || len(rules) != len(dns.RuleOrder) {
			return ErrInvalidPlan
		}
		for i, rule := range rules {
			// An ordered candidate list compiles to one published selector
			// group, so the DNS rule keeps its own egress and alternatives.
			if rule.ID != dns.RuleOrder[i] || rule.Action.Kind != domain.ActionRoute ||
				len(rule.Action.Alternatives)+1 > maxLinuxSelectorCandidates {
				return ErrInvalidPlan
			}
		}
		bySource[source] = rules
	}
	block := domain.Action{Kind: domain.ActionBlock}
	for i := range dns.RuleOrder {
		// The ordinary partitioner only sees static predicates. Compile each
		// domain rule independently and let the native set decide first match.
		if err := forEachLinuxPolicyClass(sources, func(source domain.LinuxForwardBlock) domain.Policy {
			return domain.Policy{Default: &block, Rules: bySource[source][i : i+1]}
		}, emit); err != nil {
			return err
		}
	}
	return nil
}

func appendOpenWrtPolicyClass(program *domain.LinuxRoutedProgram, source domain.LinuxForwardBlock, class PolicyTrafficClass,
	transport *domain.LinuxRoutedTransport, protocol *uint8, egresses map[openWrtPolicyEgressKey]OpenWrtPolicyEgress, scope *domain.LinuxBlockScope) error {
	if class.Action.Kind == domain.ActionBlock {
		return nil
	}
	if class.Action.Kind != domain.ActionRoute {
		return hostRouteUnsupported("intent.rules."+class.RuleID, "a selected, native-verified egress is required")
	}
	destinations := linuxPolicyDestinations(class.Destination, scope)
	if len(destinations) == 0 {
		return nil
	}
	bits := source.Source.Addr().BitLen()
	choices := append([]string{class.Action.Egress}, class.Action.Alternatives...)
	group, selects, err := openWrtSelectorGroup(class.RuleID, choices, egresses, bits)
	if err != nil {
		return err
	}
	selected := choices[0]
	if selects {
		if !slices.ContainsFunc(program.Selectors, func(g domain.LinuxSelectorGroup) bool { return g.ID == group.ID }) {
			program.Selectors = append(program.Selectors, group)
		}
		selected = group.Candidates[group.Initial].EgressID
	}
	egress, exists := egresses[openWrtPolicyEgressKey{selected, bits}]
	if !exists {
		return hostRouteUnsupported("intent.rules."+class.RuleID, "a selected, native-verified egress is required")
	}
	for _, destination := range destinations {
		if destination.First.BitLen() != source.Source.Addr().BitLen() || egress.FamilyBits() != destination.First.BitLen() {
			return ErrInvalidPlan
		}
		bound := netip.Addr{}
		if destination.First != destination.Last {
			bound = destination.Last
		}
		rule := class.RuleID
		if rule == "" {
			rule = "default"
		}
		canonicalSource := source.Source.Masked()
		var sourceLast netip.Addr
		if canonicalSource.Bits() < canonicalSource.Addr().BitLen() {
			sourceLast = domain.LastPrefixAddress(canonicalSource)
		}
		route := domain.LinuxRouteSelection{SubjectID: source.SubjectID, RuleID: rule, EgressID: egress.ID, EgressLeaseID: egress.LeaseID,
			Source: canonicalSource.Addr(), SourceLast: sourceLast, Destination: destination.First, DestinationLast: bound, Ingress: source.Interface, Egress: egress.Interface, Gateway: egress.Gateway, DeviceRoute: !egress.Gateway.IsValid(),
			Mark: egress.Mark, Mask: egress.Mask, Table: egress.Table, LookupPriority: egress.LookupPriority, TerminalPriority: egress.TerminalPriority, MaxPacketBytes: egress.MaxPacketBytes,
			Transport: transport, IPProtocol: protocol, AddressIntervals: (bound.IsValid() || sourceLast.IsValid()) && transport == nil}
		if selects {
			route.SelectorID = group.ID
		}
		program.Routes = append(program.Routes, route)
		if len(program.Routes) > maxHostRoutePairs {
			return ErrPolicyClassLimit
		}
	}
	return nil
}

// Family is explicit for a device default; gateway routes retain their existing wire format.
func (e OpenWrtPolicyEgress) FamilyBits() int {
	if e.Gateway.IsValid() {
		return e.Gateway.BitLen()
	}
	if e.Family == domain.PathIPv4 {
		return 32
	}
	if e.Family == domain.PathIPv6 {
		return 128
	}
	return 0
}
func (e OpenWrtPolicyEgress) validNextHop() bool {
	if e.Gateway.IsValid() {
		return e.Family == "" && validAddress(e.Gateway) && e.Gateway.IsGlobalUnicast()
	}
	return e.FamilyBits() != 0
}

// openWrtSelectorGroup resolves a rule's ordered candidates. A single choice
// stays a fixed route; two or more publish a selector over every approved
// candidate. fw4 exposes no per-egress availability proof to this compiler, so
// the initial position is the policy's own leading choice.
func openWrtSelectorGroup(rule string, choices []string, egresses map[openWrtPolicyEgressKey]OpenWrtPolicyEgress,
	bits int,
) (domain.LinuxSelectorGroup, bool, error) {
	key := rule
	if key == "" {
		key = "default"
	}
	if len(choices) < 2 {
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
		egress, ok := egresses[openWrtPolicyEgressKey{target, bits}]
		if !ok {
			return domain.LinuxSelectorGroup{}, false, hostRouteUnsupported("intent.rules."+key, "an egress choice is absent from the verified OpenWrt template")
		}
		// Positions keep the policy's own candidate order, so a published
		// position always names the candidate the operator approved.
		position := domain.SelectorPosition(index)
		group.Candidates = append(group.Candidates, domain.LinuxSelectorCandidate{Position: position, EgressID: egress.ID,
			LeaseID: egress.LeaseID, Interface: egress.Interface, DeviceRoute: !egress.Gateway.IsValid(), Gateway: egress.Gateway, Mark: egress.Mark, Mask: egress.Mask, Table: egress.Table})
	}
	return group, true, nil
}

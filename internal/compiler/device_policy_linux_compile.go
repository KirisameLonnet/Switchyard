package compiler

import (
	"errors"
	"net/netip"
	"slices"

	"switchyard/internal/domain"
)

// LinuxDevicePolicyModel describes the attachment, clients and choices that
// native preparation must prove for one Linux node or network namespace.
type LinuxDevicePolicyModel struct {
	Scope        domain.NodeRecoveryScope   `json:"scope"`
	Destinations domain.LinuxBlockScope     `json:"destinations"`
	NFTVersion   string                     `json:"nftVersion"`
	Prerouting   domain.LinuxRouteChain     `json:"prerouting"`
	Forwarding   domain.LinuxRouteChain     `json:"forwarding"`
	Sources      []domain.LinuxForwardBlock `json:"sources"`
	Egresses     []LinuxDevicePolicyEgress  `json:"egresses"`
	RoutePool    *domain.LinuxMeshPool      `json:"routePool,omitempty"`
	// AddressSetPrefixBudget is the node's declared routed prefix budget.
	// Zero keeps the product limit; a larger claim is rejected.
	AddressSetPrefixBudget uint32 `json:"addressSetPrefixBudget,omitempty"`
}

type LinuxDevicePolicyEgress struct {
	ID             string                     `json:"id"`
	LeaseID        string                     `json:"leaseId"`
	Interface      string                     `json:"interface"`
	Family         domain.PathAddressFamily   `json:"family"`
	Gateway        netip.Addr                 `json:"gateway,omitzero"`
	WireGuard      *domain.LinuxWireGuardPath `json:"wireGuard,omitempty"`
	Slot           domain.LinuxMeshSlot       `json:"slot"`
	MaxPacketBytes uint32                     `json:"maxPacketBytes"`
	Unavailable    bool                       `json:"unavailable,omitempty"`
}

type linuxDeviceEgressKey struct {
	id     string
	family domain.PathAddressFamily
}

// CompileLinuxDevicePolicyProgram keeps each role's independent first-match
// policy and renders the complete authorized set of devices for the node.
// The agent checks current native leases and reachability before applying it.
func CompileLinuxDevicePolicyProgram(deployment DevicePolicyDeployment, model LinuxDevicePolicyModel) (domain.LinuxRoutedProgram, error) {
	var empty domain.LinuxRoutedProgram
	if err := deployment.checkNativeModel(model.Scope, &model.Destinations, domain.InventoryLinuxNetlink); err != nil {
		return empty, err
	}
	exits, err := linuxDeviceEgresses(model)
	if err != nil {
		return empty, err
	}
	if err := verifyDevicePolicyRegisteredEndpoints(deployment, func(ref domain.EgressCandidateReference) bool {
		exit, ok := exits[linuxDeviceEgressKey{ref.CandidateID, domain.PathAddressFamily(ref.Family)}]
		return ok && ref.LeaseID == exit.LeaseID && ref.SubjectID == ""
	}); err != nil {
		return empty, err
	}
	sources := make([]domain.LinuxForwardBlock, 0, len(deployment.manifest.Roles))
	for _, role := range deployment.manifest.Roles {
		subject := domain.RoleBindingResourceID(role.Version.Intent.Subject)
		for _, address := range role.Sources {
			if !slices.ContainsFunc(model.Sources, func(known domain.LinuxForwardBlock) bool {
				return known.Interface == role.NativeDevice && known.Source == address
			}) {
				return empty, devicePolicyAmbiguous("inventory.ingress.sources", "device classifier is outside the registered Linux deployment")
			}
			sources = append(sources, domain.LinuxForwardBlock{SubjectID: subject, Interface: role.NativeDevice, Source: address})
		}
	}
	// This entry point has no capability schema, so it keeps the fixed-choice
	// behaviour every enrolled v1 profile was compiled with. The v2 release
	// passes selectors = true through lowerLinuxDevicePolicy.
	return lowerLinuxDevicePolicy(model, sources, exits, "", false, func(source domain.LinuxForwardBlock) domain.Policy {
		return deployment.policies[source.SubjectID]
	})
}

func lowerLinuxDevicePolicy(model LinuxDevicePolicyModel, sources []domain.LinuxForwardBlock, exits map[linuxDeviceEgressKey]LinuxDevicePolicyEgress,
	withdrawal string, selectors bool, policyFor func(domain.LinuxForwardBlock) domain.Policy,
) (domain.LinuxRoutedProgram, error) {
	var empty domain.LinuxRoutedProgram
	program := domain.LinuxRoutedProgram{NodeID: model.Scope.NodeID, NamespaceID: model.Scope.NamespaceID, NFTVersion: model.NFTVersion,
		GuardNextHop: true, Prerouting: model.Prerouting, Forwarding: model.Forwarding,
		ManagedSources: sources, Routes: []domain.LinuxRouteSelection{},
		DevicePolicy: &domain.LinuxRoutedDevicePolicy{Scope: model.Destinations, WithdrawalOf: withdrawal}}
	budget, err := routedAddressSetBudget(model.AddressSetPrefixBudget)
	if err != nil {
		return empty, err
	}
	classCount := 0
	for _, source := range sources {
		policy := policyFor(source)
		// A policy holding one large destination list keeps its rule order,
		// protocols, ports and source predicates; only a large destination
		// becomes an interval set, and the default action is the last class.
		if addressClassSetRequired(policy, len(sources)) {
			if err := appendLinuxOrderedRoutes(&program, source, policy, &program.DevicePolicy.Scope, exits, model.RoutePool != nil, selectors, budget); err != nil {
				return empty, err
			}
			continue
		}
		count, err := forEachLinuxPolicyClassFor(source, policy, func(source domain.LinuxForwardBlock, class PolicyTrafficClass,
			transport *domain.LinuxRoutedTransport, protocol *uint8,
		) error {
			return appendLinuxDevicePolicyClass(&program, source, class, transport, protocol, exits, model.RoutePool != nil, selectors)
		})
		if err != nil {
			return empty, addressClassDiagnostic(err)
		}
		classCount += count
		if classCount > maxImpactClasses {
			return empty, addressClassDiagnostic(ErrPolicyClassLimit)
		}
	}
	if _, _, err := RenderLinuxHostRouteNFT(program); err != nil {
		return empty, err
	}
	return program, nil
}

// addressClassDiagnostic turns a bounded-classifier failure into a
// diagnostic that names the rule shape a large prefix list requires.
func addressClassDiagnostic(err error) error {
	if errors.Is(err, ErrPolicyClassLimit) {
		return CompileDiagnostic{Code: "unsupported-capability", Field: "intent.rules",
			Details: "policy traffic classes exceed the compilation budget; split the rule's source, protocol or port predicates"}
	}
	return err
}

func linuxDeviceEgresses(model LinuxDevicePolicyModel) (map[linuxDeviceEgressKey]LinuxDevicePolicyEgress, error) {
	if len(model.Egresses) > 2*domain.MaxLinuxRoutedEgresses || model.RoutePool != nil && !model.RoutePool.Valid() {
		return nil, ErrInvalidPlan
	}
	exits := make(map[linuxDeviceEgressKey]LinuxDevicePolicyEgress, len(model.Egresses))
	for _, exit := range model.Egresses {
		key := linuxDeviceEgressKey{exit.ID, exit.Family}
		slot := exit.Slot
		if _, duplicate := exits[key]; duplicate || !validPlanID(exit.ID) || !validPlanID(exit.LeaseID) || !validLinuxInterface(exit.Interface) ||
			!validLinuxDeviceEgressPath(exit) || !validHostRouteSlots(slot.Mark, slot.Mask, slot.Table, slot.LookupPriority, slot.TerminalPriority) ||
			model.RoutePool != nil && !model.RoutePool.Owns(slot) {
			return nil, ErrInvalidPlan
		}
		for priorKey, prior := range exits {
			if key.family == priorKey.family && (slot.Mask != prior.Slot.Mask || slot.Mark == prior.Slot.Mark || slot.Table == prior.Slot.Table ||
				slot.LookupPriority == prior.Slot.LookupPriority || slot.LookupPriority == prior.Slot.TerminalPriority ||
				slot.TerminalPriority == prior.Slot.LookupPriority || slot.TerminalPriority == prior.Slot.TerminalPriority) {
				return nil, ErrInvalidPlan
			}
		}
		exits[key] = exit
	}
	return exits, nil
}

func validLinuxDeviceEgressPath(exit LinuxDevicePolicyEgress) bool {
	minimum := uint32(20)
	switch exit.Family {
	case domain.PathIPv4:
	case domain.PathIPv6:
		minimum = 1280
	default:
		return false
	}
	if exit.MaxPacketBytes < minimum || exit.MaxPacketBytes > 65535 {
		return false
	}
	if path := exit.WireGuard; path != nil {
		return !exit.Gateway.IsValid() && path.Valid() && path.Local.Interface == exit.Interface &&
			exit.MaxPacketBytes <= min(path.Local.MTU, path.Remote.MTU)
	}
	return validAddress(exit.Gateway) && exit.Gateway.IsGlobalUnicast() && nativeEgressFamily(exit.Gateway) == string(exit.Family)
}

func appendLinuxDevicePolicyClass(program *domain.LinuxRoutedProgram, source domain.LinuxForwardBlock, class PolicyTrafficClass,
	transport *domain.LinuxRoutedTransport, protocol *uint8, exits map[linuxDeviceEgressKey]LinuxDevicePolicyEgress, owned, selectors bool,
) error {
	if class.Action.Kind == domain.ActionBlock {
		return nil
	}
	destinations := linuxPolicyDestinations(class.Destination, &program.DevicePolicy.Scope)
	if len(destinations) == 0 {
		return nil
	}
	if class.Action.Kind != domain.ActionRoute {
		return hostRouteUnsupported("intent.rules."+class.RuleID, "a selected Linux egress is required")
	}
	family := domain.PathAddressFamily(nativeEgressFamily(source.Source.Addr()))
	choices := append([]string{class.Action.Egress}, class.Action.Alternatives...)
	for _, candidate := range choices {
		if _, known := exits[linuxDeviceEgressKey{candidate, family}]; !known {
			return hostRouteUnsupported("intent.rules."+class.RuleID, "an egress choice is absent from the verified Linux template")
		}
	}
	rule := class.RuleID
	if rule == "" {
		rule = "default"
	}
	group, selects, err := deviceSelectorGroup(rule, choices, exits, family, source.Source.Addr().BitLen(), selectors)
	if err != nil {
		return err
	}
	initialPosition := domain.SelectorPosition(0)
	if selects {
		if !slices.ContainsFunc(program.Selectors, func(g domain.LinuxSelectorGroup) bool { return g.ID == group.ID }) {
			program.Selectors = append(program.Selectors, group)
		}
		// Every unavailable candidate keeps the empty-table proof the node
		// checks; only the approved position carries traffic.
		for _, candidate := range choices {
			if exit := exits[linuxDeviceEgressKey{candidate, family}]; exit.Unavailable {
				recordUnavailableLinuxDeviceEgress(program, exit, source.Source.Addr().BitLen())
			}
		}
		initialPosition = group.Initial
	}
	for _, span := range destinations {
		selected := initialPosition
		if !selects {
			for index, candidate := range choices {
				exit := exits[linuxDeviceEgressKey{candidate, family}]
				if exit.Unavailable {
					recordUnavailableLinuxDeviceEgress(program, exit, source.Source.Addr().BitLen())
					continue
				}
				selected = domain.SelectorPosition(index)
				break
			}
			initialPosition = selected
		}
		exit := exits[linuxDeviceEgressKey{choices[selected], family}]
		if exit.Unavailable {
			continue
		}
		route, ok := linuxDeviceRouteSelection(rule, source, span, exit, transport, protocol, owned)
		if !ok {
			continue
		}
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

// deviceSelectorGroup resolves a rule's ordered candidates into a published
// group. A single choice is a fixed route; two or more publish a selector whose
// initial position keeps the first available candidate the version selected.
func deviceSelectorGroup(rule string, choices []string, exits map[linuxDeviceEgressKey]LinuxDevicePolicyEgress,
	family domain.PathAddressFamily, bits int, enabled bool,
) (domain.LinuxSelectorGroup, bool, error) {
	if !enabled || len(choices) < 2 {
		return domain.LinuxSelectorGroup{}, false, nil
	}
	if len(choices) > maxLinuxSelectorCandidates {
		return domain.LinuxSelectorGroup{}, false, hostRouteUnsupported("intent.rules."+rule, "the policy group exceeds the approved candidate limit")
	}
	seen := make(map[string]bool, len(choices))
	group := domain.LinuxSelectorGroup{ID: hostSelectorID(choices, bits), Family: family}
	initial, found := domain.SelectorPosition(0), false
	for index, target := range choices {
		if seen[target] {
			return domain.LinuxSelectorGroup{}, false, hostRouteUnsupported("intent.rules."+rule, "the policy group repeats a candidate egress")
		}
		seen[target] = true
		exit := exits[linuxDeviceEgressKey{target, family}]
		position := domain.SelectorPosition(index)
		candidate := domain.LinuxSelectorCandidate{Position: position, EgressID: exit.ID, LeaseID: exit.LeaseID,
			Interface: exit.Interface, DeviceRoute: !exit.Gateway.IsValid() && exit.WireGuard == nil, Gateway: exit.Gateway, Mark: exit.Slot.Mark, Mask: exit.Slot.Mask, Table: exit.Slot.Table}
		if exit.WireGuard != nil {
			peer := exit.WireGuard.Local
			candidate.WireGuard = &peer
		}
		group.Candidates = append(group.Candidates, candidate)
		if !found && !exit.Unavailable {
			initial, found = position, true
		}
	}
	if !found {
		return domain.LinuxSelectorGroup{}, false, nil
	}
	group.Initial = initial
	return group, true, nil
}

func recordUnavailableLinuxDeviceEgress(program *domain.LinuxRoutedProgram, exit LinuxDevicePolicyEgress, familyBits int) {
	if slices.ContainsFunc(program.UnavailableEgresses, func(previous domain.LinuxUnavailableEgress) bool {
		return previous.EgressID == exit.ID && previous.FamilyBits() == familyBits
	}) {
		return
	}
	slot := exit.Slot
	unavailable := domain.LinuxUnavailableEgress{EgressID: exit.ID, LeaseID: exit.LeaseID, Interface: exit.Interface,
		Gateway: exit.Gateway, Mark: slot.Mark, Mask: slot.Mask, Table: slot.Table,
		LookupPriority: slot.LookupPriority, TerminalPriority: slot.TerminalPriority}
	if exit.WireGuard != nil {
		unavailable.Family, unavailable.WireGuard = exit.Family, &exit.WireGuard.Local
	}
	program.UnavailableEgresses = append(program.UnavailableEgresses, unavailable)
}

func linuxDeviceRouteSelection(rule string, source domain.LinuxForwardBlock, span domain.LinuxAddressInterval, exit LinuxDevicePolicyEgress,
	transport *domain.LinuxRoutedTransport, protocol *uint8, owned bool,
) (domain.LinuxRouteSelection, bool) {
	canonical := source.Source.Masked()
	return linuxDeviceRouteSelectionForSpan(rule, source, domain.LinuxAddressInterval{
		First: canonical.Addr(), Last: domain.LastPrefixAddress(canonical),
	}, span, exit, transport, protocol, owned)
}

func linuxDeviceRouteSelectionForSpan(rule string, source domain.LinuxForwardBlock, srcSpan, span domain.LinuxAddressInterval, exit LinuxDevicePolicyEgress,
	transport *domain.LinuxRoutedTransport, protocol *uint8, owned bool,
) (domain.LinuxRouteSelection, bool) {
	slot := exit.Slot
	var sourceLast netip.Addr
	if srcSpan.Last != srcSpan.First {
		sourceLast = srcSpan.Last
	}
	route := domain.LinuxRouteSelection{SubjectID: source.SubjectID, RuleID: rule, EgressID: exit.ID, EgressLeaseID: exit.LeaseID,
		Source: srcSpan.First, SourceLast: sourceLast, Destination: span.First, Ingress: source.Interface, Egress: exit.Interface,
		DeviceRoute: !exit.Gateway.IsValid() && exit.WireGuard == nil, Gateway: exit.Gateway,
		WireGuard: exit.WireGuard, Mark: slot.Mark, Mask: slot.Mask, Table: slot.Table, LookupPriority: slot.LookupPriority,
		TerminalPriority: slot.TerminalPriority, MaxPacketBytes: exit.MaxPacketBytes, Transport: transport, IPProtocol: protocol, MeshOwned: owned}
	if span.Last != span.First {
		route.DestinationLast = span.Last
	}
	if span.Last != span.First || sourceLast.IsValid() {
		route.AddressIntervals = transport == nil
	}
	if path := exit.WireGuard; path != nil && route.DestinationLast.IsValid() {
		for _, prefix := range path.Local.AllowedIPs {
			if prefix.Contains(span.First) && prefix.Contains(span.Last) {
				route.WireGuardPrefix = prefix
				break
			}
		}
	}
	return route, validRouteSelection(route, "")
}

// linuxDeviceSetRouteSelection matches every member of one interval set with
// a single classification rule. The next hop is a gateway or point-to-point
// device, so the set needs no per-destination proof.
func linuxDeviceSetRouteSelection(rule string, source domain.LinuxForwardBlock, setName string, exit LinuxDevicePolicyEgress,
	transport *domain.LinuxRoutedTransport, protocol *uint8, owned bool,
) (domain.LinuxRouteSelection, bool) {
	canonical := source.Source.Masked()
	return linuxDeviceSetRouteSelectionForSpan(rule, source, domain.LinuxAddressInterval{
		First: canonical.Addr(), Last: domain.LastPrefixAddress(canonical),
	}, setName, exit, transport, protocol, owned)
}

func linuxDeviceSetRouteSelectionForSpan(rule string, source domain.LinuxForwardBlock, srcSpan domain.LinuxAddressInterval, setName string, exit LinuxDevicePolicyEgress,
	transport *domain.LinuxRoutedTransport, protocol *uint8, owned bool,
) (domain.LinuxRouteSelection, bool) {
	slot := exit.Slot
	var sourceLast netip.Addr
	if srcSpan.Last != srcSpan.First {
		sourceLast = srcSpan.Last
	}
	route := domain.LinuxRouteSelection{SubjectID: source.SubjectID, RuleID: rule, EgressID: exit.ID, EgressLeaseID: exit.LeaseID,
		Source: srcSpan.First, SourceLast: sourceLast, Ingress: source.Interface, Egress: exit.Interface,
		DeviceRoute: !exit.Gateway.IsValid() && exit.WireGuard == nil, Gateway: exit.Gateway,
		Mark: slot.Mark, Mask: slot.Mask, Table: slot.Table, LookupPriority: slot.LookupPriority,
		TerminalPriority: slot.TerminalPriority, MaxPacketBytes: exit.MaxPacketBytes, Transport: transport, IPProtocol: protocol,
		MeshOwned: owned, DestinationSet: setName}
	return route, validRouteSelection(route, "")
}

package compiler

import (
	"net/netip"
	"reflect"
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
}

type OpenWrtPolicyEgress struct {
	ID               string     `json:"id"`
	LeaseID          string     `json:"leaseId"`
	Interface        string     `json:"interface"`
	Gateway          netip.Addr `json:"gateway"`
	Mark             uint32     `json:"mark"`
	Mask             uint32     `json:"mask"`
	Table            uint32     `json:"table"`
	LookupPriority   uint32     `json:"lookupPriority"`
	TerminalPriority uint32     `json:"terminalPriority"`
	MaxPacketBytes   uint32     `json:"maxPacketBytes"`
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
		key := openWrtPolicyEgressKey{egress.ID, egress.Gateway.BitLen()}
		if _, exists := egresses[key]; exists || !validPlanID(egress.ID) || !validPlanID(egress.LeaseID) {
			return empty, ErrInvalidPlan
		}
		for _, prior := range egresses {
			if prior.Mask != egress.Mask || prior.Mark == egress.Mark || prior.Table == egress.Table ||
				prior.LookupPriority == egress.LookupPriority || prior.LookupPriority == egress.TerminalPriority || prior.TerminalPriority == egress.LookupPriority || prior.TerminalPriority == egress.TerminalPriority {
				return empty, ErrInvalidPlan
			}
		}
		egresses[key] = egress
	}
	classCount := 0
	for _, source := range program.ManagedSources {
		if !routeHost(source.Source) {
			return empty, hostRouteUnsupported("inventory.ingress", "individual observed client addresses are required")
		}
		policy := policyFor(source)
		if policy.Default == nil {
			return empty, ErrInvalidPlan
		}
		classes, err := ClassifyPolicyTraffic(policy, source.Source)
		if err != nil {
			return empty, err
		}
		classCount += len(classes)
		if classCount > maxImpactClasses {
			return empty, ErrPolicyClassLimit
		}
		for first := 0; first < len(classes); {
			last := first + 1
			for last < len(classes) && classes[last].Destination == classes[first].Destination && classes[last].Source == classes[first].Source {
				last++
			}
			group := classes[first:last]
			merged := true
			for _, class := range group {
				if class.Action == nil {
					return empty, hostRouteUnsupported("intent", class.Diagnostic)
				}
				merged = merged && class.RuleID == group[0].RuleID && reflect.DeepEqual(class.Action, group[0].Action)
			}
			if merged {
				if err := appendOpenWrtPolicyClass(&program, source, group[0], nil, nil, egresses, model.Scope); err != nil {
					return empty, err
				}
			} else {
				for _, class := range group {
					if class.Action.Kind == domain.ActionBlock {
						continue
					}
					for _, protocol := range class.Protocols {
						p := uint8(protocol)
						var transport *domain.LinuxRoutedTransport
						var ipProtocol *uint8
						if class.Ports != nil {
							transport = &domain.LinuxRoutedTransport{Protocol: p, First: class.Ports.First, Last: class.Ports.Last}
						} else {
							ipProtocol = &p
						}
						if err := appendOpenWrtPolicyClass(&program, source, class, transport, ipProtocol, egresses, model.Scope); err != nil {
							return empty, err
						}
					}
				}
			}
			first = last
		}
	}
	p := domain.OpenWrtPolicyProgram{SchemaVersion: domain.OpenWrtPolicyProgramVersion, Lease: model.Lease, Routing: program, Scope: model.Scope, RemovalOf: model.RemovalOf, DNS: model.DNS}
	if err := ValidateOpenWrtPolicy(p); err != nil {
		return empty, err
	}
	return p, nil
}

func appendOpenWrtPolicyClass(program *domain.LinuxRoutedProgram, source domain.LinuxForwardBlock, class PolicyTrafficClass,
	transport *domain.LinuxRoutedTransport, protocol *uint8, egresses map[openWrtPolicyEgressKey]OpenWrtPolicyEgress, scope *domain.LinuxBlockScope) error {
	if class.Action.Kind == domain.ActionBlock {
		return nil
	}
	if class.Action.Kind != domain.ActionRoute || len(class.Action.Alternatives) != 0 {
		return hostRouteUnsupported("intent.rules."+class.RuleID, "a selected, native-verified egress is required")
	}
	var destinations []domain.LinuxAddressInterval
	if scope == nil {
		destinations = domain.SplitLinuxUnicastRange(class.Destination.First, class.Destination.Last)
	} else {
		excluded := append(slices.Clone(scope.InternalDestinations), scope.ManagementDestinations...)
		for _, allowed := range scope.InternetDestinations {
			if allowed.Addr().BitLen() != class.Destination.First.BitLen() {
				continue
			}
			first, last := class.Destination.First, class.Destination.Last
			if allowed.Addr().Compare(first) > 0 {
				first = allowed.Addr()
			}
			if end := domain.LastPrefixAddress(allowed); end.Compare(last) < 0 {
				last = end
			}
			if first.Compare(last) <= 0 {
				destinations = append(destinations, domain.SplitLinuxUnicastRange(first, last, excluded...)...)
			}
		}
	}
	if len(destinations) == 0 {
		return nil
	}
	egress, exists := egresses[openWrtPolicyEgressKey{class.Action.Egress, source.Source.Addr().BitLen()}]
	if !exists {
		return hostRouteUnsupported("intent.rules."+class.RuleID, "a selected, native-verified egress is required")
	}
	for _, destination := range destinations {
		if destination.First.BitLen() != source.Source.Addr().BitLen() || egress.Gateway.BitLen() != destination.First.BitLen() {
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
		program.Routes = append(program.Routes, domain.LinuxRouteSelection{SubjectID: source.SubjectID, RuleID: rule, EgressID: egress.ID, EgressLeaseID: egress.LeaseID,
			Source: source.Source.Addr(), Destination: destination.First, DestinationLast: bound, Ingress: source.Interface, Egress: egress.Interface, Gateway: egress.Gateway,
			Mark: egress.Mark, Mask: egress.Mask, Table: egress.Table, LookupPriority: egress.LookupPriority, TerminalPriority: egress.TerminalPriority, MaxPacketBytes: egress.MaxPacketBytes,
			Transport: transport, IPProtocol: protocol, AddressIntervals: bound.IsValid() && transport == nil})
		if len(program.Routes) > maxHostRoutePairs {
			return ErrPolicyClassLimit
		}
	}
	return nil
}

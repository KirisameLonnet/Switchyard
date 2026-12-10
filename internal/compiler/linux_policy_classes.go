package compiler

import (
	"reflect"
	"slices"

	"switchyard/internal/domain"
)

type linuxPolicyClassEmitter func(domain.LinuxForwardBlock, PolicyTrafficClass, *domain.LinuxRoutedTransport, *uint8) error

// Both native adapters expand the same ordered transport policy into classes.
func forEachLinuxPolicyClass(sources []domain.LinuxForwardBlock, policyFor func(domain.LinuxForwardBlock) domain.Policy, emit linuxPolicyClassEmitter) error {
	classCount := 0
	for _, source := range sources {
		count, err := forEachLinuxPolicyClassFor(source, policyFor(source), emit)
		classCount += count
		if err != nil {
			return err
		}
		if classCount > maxImpactClasses {
			return ErrPolicyClassLimit
		}
	}
	return nil
}

// forEachLinuxPolicyClassFor expands one role's policy and reports the number
// of classes it produced so a caller can share the work budget.
func forEachLinuxPolicyClassFor(source domain.LinuxForwardBlock, policy domain.Policy, emit linuxPolicyClassEmitter) (int, error) {
	if !routeHost(source.Source) {
		return 0, hostRouteUnsupported("inventory.ingress", "individual observed client addresses are required")
	}
	if policy.Default == nil {
		return 0, ErrInvalidPlan
	}
	classes, err := ClassifyPolicyTraffic(policy, source.Source)
	if err != nil {
		return 0, err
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
				return 0, hostRouteUnsupported("intent", class.Diagnostic)
			}
			merged = merged && class.RuleID == group[0].RuleID && reflect.DeepEqual(class.Action, group[0].Action)
		}
		if merged {
			if err := emit(source, group[0], nil, nil); err != nil {
				return 0, err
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
					if err := emit(source, class, transport, ipProtocol); err != nil {
						return 0, err
					}
				}
			}
		}
		first = last
	}
	return len(classes), nil
}

func linuxPolicyDestinations(destination AddressClass, scope *domain.LinuxBlockScope) []domain.LinuxAddressInterval {
	var destinations []domain.LinuxAddressInterval
	if scope == nil {
		return domain.SplitLinuxUnicastRange(destination.First, destination.Last)
	}
	excluded := append(slices.Clone(scope.InternalDestinations), scope.ManagementDestinations...)
	for _, allowed := range scope.InternetDestinations {
		if allowed.Addr().BitLen() != destination.First.BitLen() {
			continue
		}
		first, last := destination.First, destination.Last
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
	return destinations
}

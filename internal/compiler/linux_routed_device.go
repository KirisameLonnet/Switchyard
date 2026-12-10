package compiler

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"

	"switchyard/internal/domain"
)

func LinuxRoutedProgramDigest(program domain.LinuxRoutedProgram) string {
	raw, _ := json.Marshal(program)
	return policyDigest(raw)
}

// LinuxRoutedScopeRules shares destination ownership between the compiler,
// netlink writer and exact native readback. Legacy routed releases keep their
// original source-only guard.
func LinuxRoutedScopeRules(program domain.LinuxRoutedProgram) ([]LinuxBlockRule, error) {
	if program.MeshRetirementOf != "" {
		if !validPathDigest(program.MeshRetirementOf) || !program.GuardNextHop || program.DevicePolicy != nil ||
			len(program.ManagedSources)+len(program.Routes)+len(program.UnavailableEgresses)+len(program.Selectors) != 0 {
			return nil, ErrInvalidPlan
		}
		return nil, nil
	}
	var scope *domain.LinuxBlockScope
	if device := program.DevicePolicy; device != nil {
		canonical, err := device.Scope.Canonical()
		if err != nil || !reflect.DeepEqual(canonical, device.Scope) || !program.GuardNextHop {
			return nil, ErrInvalidPlan
		}
		if device.WithdrawalOf != "" {
			if !validPathDigest(device.WithdrawalOf) || len(program.ManagedSources) != 0 ||
				len(program.Routes) != 0 || len(program.UnavailableEgresses) != 0 || len(program.Selectors) != 0 {
				return nil, ErrInvalidPlan
			}
			return nil, nil
		}
		scope = &device.Scope
		for _, source := range program.ManagedSources {
			if !routeHost(source.Source) || !hasFamily(scope.InternetDestinations, source.Source.Addr()) {
				return nil, ErrInvalidPlan
			}
		}
		for _, route := range program.Routes {
			if !linuxRoutedDestinationCovered(program, route, *scope) {
				return nil, ErrInvalidPlan
			}
		}
	}
	return LinuxBlockRules(domain.LinuxBlockProgram{Drop: program.ManagedSources, Scope: scope})
}

// linuxRoutedDestinationCovered proves that every address a selection can
// match lies inside the reviewed internet scope and outside its exclusions.
func linuxRoutedDestinationCovered(program domain.LinuxRoutedProgram, route domain.LinuxRouteSelection, scope domain.LinuxBlockScope) bool {
	intervals := routeDestinationIntervals(program, route)
	if len(intervals) == 0 {
		return false
	}
	for _, interval := range intervals {
		first, last := interval.First, interval.Last
		if !first.IsValid() || first.BitLen() != last.BitLen() || first.Compare(last) > 0 {
			return false
		}
		if !slices.ContainsFunc(scope.InternetDestinations, func(prefix netip.Prefix) bool {
			return prefix.Contains(first) && prefix.Contains(last)
		}) {
			return false
		}
		for _, prefixes := range [][]netip.Prefix{scope.InternalDestinations, scope.ManagementDestinations} {
			for _, prefix := range prefixes {
				if prefix.Addr().BitLen() == first.BitLen() && prefix.Addr().Compare(last) <= 0 && domain.LastPrefixAddress(prefix).Compare(first) >= 0 {
					return false
				}
			}
		}
	}
	return true
}

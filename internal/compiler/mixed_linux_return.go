package compiler

import (
	"net/netip"
	"slices"

	"switchyard/internal/domain"
)

// linuxReturnCapability is the tenant's frozen readback of direct routes.
// The base Linux path trace stops at the ingress router and does not observe
// this final forwarding lookup toward the original ingress subject.
type linuxReturnCapability struct {
	Table        uint32             `json:"table"`
	DirectRoutes []linuxDirectRoute `json:"directRoutes"`
}

type linuxDirectRoute struct {
	Interface string       `json:"interface"`
	Prefix    netip.Prefix `json:"prefix"`
}

type LinuxStagedPlan struct {
	LinuxHostNativePlan
	Return *domain.LinuxReturnProgram `json:"return,omitempty"`
}

func (capability linuxReturnCapability) valid() bool {
	if capability.Table == 0 || capability.Table == domain.LinuxLocalRouteTable || len(capability.DirectRoutes) == 0 ||
		len(capability.DirectRoutes) > maxHostRoutePairs {
		return false
	}
	seen := make(map[linuxDirectRoute]bool, len(capability.DirectRoutes))
	for _, route := range capability.DirectRoutes {
		if !validLinuxInterface(route.Interface) || !domain.ValidLinuxReturnPrefix(route.Prefix) || seen[route] {
			return false
		}
		seen[route] = true
	}
	return true
}

func (capability linuxReturnCapability) lower(program domain.LinuxRoutedProgram) (*domain.LinuxReturnProgram, error) {
	if len(program.Routes) == 0 {
		return nil, nil
	}
	result := domain.LinuxReturnProgram{Table: capability.Table, Prefixes: make([]netip.Prefix, 0, len(program.Routes))}
	for _, route := range program.Routes {
		prefix, ok := capability.selectedPrefix(route)
		if !ok {
			return nil, CompileDiagnostic{Code: "unreachable-path", NodeID: program.NodeID, Field: "capabilities.linux.nodes.return.directRoutes",
				Details: "a unique frozen direct route must cover the complete reply destination range"}
		}
		result.Prefixes = append(result.Prefixes, prefix)
	}
	return &result, nil
}

func (capability linuxReturnCapability) selectedPrefix(route domain.LinuxRouteSelection) (netip.Prefix, bool) {
	rangeTo := route.LastSource()
	var selected netip.Prefix
	for _, observed := range capability.DirectRoutes {
		prefix := observed.Prefix
		if !prefix.Contains(route.Source) && (prefix.Addr().BitLen() != route.Source.BitLen() ||
			prefix.Addr().Compare(route.Source) < 0 || prefix.Addr().Compare(rangeTo) > 0) {
			continue
		}
		if selected.IsValid() || observed.Interface != route.Ingress || !prefix.Contains(route.Source) || !prefix.Contains(rangeTo) {
			return netip.Prefix{}, false
		}
		selected = prefix
	}
	return selected, selected.IsValid()
}

func (plan LinuxStagedPlan) validReturn() bool {
	return plan.Return == nil || plan.Return.Valid(plan.Program)
}

func (g mixedStageGraph) linuxReturnNeededByRemote(scope RouteScope) bool {
	target := mixedStageRef{scope: scope, stage: domain.PrepareReturn}
	for _, prerequisites := range g {
		if prerequisites[target] {
			return true
		}
	}
	return false
}

// A local-only return proof cannot serve a different scope's transit path.
// Activation of this scope still requires its own exact PrepareReturn step.
func linuxReturnHasRemoteConsumer(steps []domain.NativePlanStep, scope RouteScope) bool {
	id := mixedStageID(RoutePlatformLinux, mixedStageRef{scope, domain.PrepareReturn})
	for _, step := range steps {
		if step.Stage == domain.PrepareReturn && slices.Contains(step.Prerequisites, id) {
			return true
		}
	}
	return false
}

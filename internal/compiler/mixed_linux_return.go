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
	Table          uint32             `json:"table"`
	DirectRoutes   []linuxDirectRoute `json:"directRoutes"`
	TransitContext string             `json:"transitRoutingContextId,omitempty"`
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
	if capability.Table == 0 || capability.Table == domain.LinuxLocalRouteTable ||
		len(capability.DirectRoutes) > maxHostRoutePairs || len(capability.DirectRoutes) == 0 && capability.TransitContext == "" ||
		capability.TransitContext != "" && !validPlanID(capability.TransitContext) {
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

func (capability linuxReturnCapability) lower(program domain.LinuxRoutedProgram, transit []domain.LinuxTransitReturnPath) (*domain.LinuxReturnProgram, error) {
	if len(program.Routes)+len(transit) == 0 {
		return nil, nil
	}
	result := domain.LinuxReturnProgram{Table: capability.Table, Prefixes: make([]netip.Prefix, 0, len(program.Routes))}
	if len(transit) != 0 {
		result.Transit, result.TransitContext = transit, capability.TransitContext
	}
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

// Legacy plans with no frozen proof remain readable. A plan with a native
// proof must cover every remote PrepareReturn edge that depends on this scope.
func (plan LinuxStagedPlan) validReturn(tenant string, steps []domain.NativePlanStep) bool {
	if plan.Return == nil {
		return true
	}
	if !plan.Return.Valid(plan.Program) || !consistentTransitLookups(plan.Return.Transit) {
		return false
	}
	linux := mixedStageID(RoutePlatformLinux, mixedStageRef{plan.scope(), domain.PrepareReturn})
	missing := make(map[string]bool)
	for _, step := range steps {
		if step.Stage == domain.PrepareReturn && slices.Contains(step.Prerequisites, linux) {
			missing[step.ID] = true
		}
	}
	covered := make(map[string]bool, len(missing))
	for _, path := range plan.Return.Transit {
		if slices.ContainsFunc(plan.Program.ManagedSources, func(source domain.LinuxForwardBlock) bool {
			return source.Interface == path.State.IngressInterfaceID && source.Source.Contains(path.Packet.Source)
		}) {
			return false // This packet could enter the managed classifier or source-drop guard.
		}
		consumer := mixedStageID(RoutePlatformOPNsense, mixedStageRef{RouteScope{path.Consumer.NodeID, path.Consumer.NamespaceID}, domain.PrepareReturn})
		if path.Consumer.TenantID != tenant || !missing[consumer] {
			return false
		}
		covered[consumer] = true
	}
	return len(missing) == len(covered)
}

func linuxReturnRequired(scope RouteScope, steps []domain.NativePlanStep) bool {
	linux := mixedStageID(RoutePlatformLinux, mixedStageRef{scope, domain.PrepareReturn})
	return slices.ContainsFunc(steps, func(step domain.NativePlanStep) bool {
		return step.Stage == domain.PrepareReturn && slices.Contains(step.Prerequisites, linux)
	})
}

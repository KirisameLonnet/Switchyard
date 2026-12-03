package compiler

import (
	"encoding/json"
	"net/netip"
	"slices"

	"switchyard/internal/domain"
)

// linuxReturnCapability is the tenant's frozen readback of reply routes.
// The base Linux path trace stops at the ingress router and does not observe
// this final forwarding lookup toward the original ingress subject.
type linuxReturnCapability struct {
	Table          uint32                    `json:"table"`
	DirectRoutes   []linuxDirectRoute        `json:"directRoutes"`
	TransitContext string                    `json:"transitRoutingContextId,omitempty"`
	RoutedRoutes   []linuxRoutedReturnRoute  `json:"routedRoutes,omitempty"`
	RoutingContext string                    `json:"routingContextId,omitempty"`
	Attachments    []domain.PathWitnessInput `json:"attachments,omitempty"`
}

type linuxDirectRoute struct {
	Interface string       `json:"interface"`
	Prefix    netip.Prefix `json:"prefix"`
}

type linuxRoutedReturnRoute struct {
	Interface     string       `json:"interface"`
	Prefix        netip.Prefix `json:"prefix"`
	Gateway       netip.Addr   `json:"gateway"`
	GatewayPrefix netip.Prefix `json:"gatewayPrefix"`
}

type LinuxStagedPlan struct {
	LinuxHostNativePlan
	Return            *domain.LinuxReturnProgram `json:"return,omitempty"`
	ReturnAttachments []LinuxReturnAttachment    `json:"returnAttachments,omitempty"`
	DNS               *domain.LinuxStagedDNSPlan `json:"dns,omitempty"`
	MeshReturn        []LinuxMeshReturnPath      `json:"meshReturn,omitempty"`
	MeshEgress        []domain.LinuxMeshSlot     `json:"meshEgress,omitempty"`
	RetireMesh        bool                       `json:"retireMesh,omitempty"`
}

func (capability linuxReturnCapability) valid() bool {
	if capability.Table == 0 || capability.Table == domain.LinuxLocalRouteTable ||
		len(capability.DirectRoutes)+len(capability.RoutedRoutes) > maxHostRoutePairs ||
		len(capability.DirectRoutes)+len(capability.RoutedRoutes) == 0 && capability.TransitContext == "" ||
		capability.TransitContext != "" && !validPlanID(capability.TransitContext) {
		return false
	}
	if (len(capability.RoutedRoutes) == 0) != (capability.RoutingContext == "") ||
		(len(capability.RoutedRoutes) == 0) != (len(capability.Attachments) == 0) || len(capability.Attachments) > maxHostRoutePairs ||
		capability.RoutingContext != "" && (!validPlanID(capability.RoutingContext) || capability.TransitContext != "" && capability.RoutingContext != capability.TransitContext) {
		return false
	}
	seenAttachments := make(map[string]bool, len(capability.Attachments))
	for _, attachment := range capability.Attachments {
		if len(attachment.NATLeases) != 0 {
			return false
		}
		if _, err := ValidatePathWitness(attachment); err != nil {
			return false
		}
		raw, err := json.Marshal(attachment)
		if err != nil || seenAttachments[string(raw)] {
			return false
		}
		seenAttachments[string(raw)] = true
	}
	seen := make(map[linuxDirectRoute]bool, len(capability.DirectRoutes))
	for _, route := range capability.DirectRoutes {
		if !validLinuxInterface(route.Interface) || !domain.ValidLinuxReturnPrefix(route.Prefix) || seen[route] {
			return false
		}
		seen[route] = true
	}
	seenRouted := make(map[linuxRoutedReturnRoute]bool, len(capability.RoutedRoutes))
	for _, route := range capability.RoutedRoutes {
		gateway := domain.LinuxReturnGateway{Gateway: route.Gateway, GatewayPrefix: route.GatewayPrefix}
		if !validLinuxInterface(route.Interface) || !domain.ValidLinuxRoutedReturnPrefix(route.Prefix) ||
			!gateway.ValidFor(route.Prefix.Addr()) || seenRouted[route] {
			return false
		}
		seenRouted[route] = true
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
	for i, route := range program.Routes {
		prefix, gateway, ok := capability.selectedRoute(route)
		if !ok {
			if len(capability.RoutedRoutes) != 0 {
				return nil, CompileDiagnostic{Code: "unreachable-path", NodeID: program.NodeID, Field: "capabilities.linux.nodes.return",
					Details: "a unique frozen direct or routed reply selection must cover the complete destination range"}
			}
			return nil, CompileDiagnostic{Code: "unreachable-path", NodeID: program.NodeID, Field: "capabilities.linux.nodes.return.directRoutes",
				Details: "a unique frozen direct route must cover the complete reply destination range"}
		}
		result.Prefixes = append(result.Prefixes, prefix)
		if gateway.Gateway.IsValid() {
			gateway.RouteIndex = uint32(i)
			result.Gateways = append(result.Gateways, gateway)
			result.RoutingContext = capability.RoutingContext
		}
	}
	return &result, nil
}

func (capability linuxReturnCapability) selectedRoute(route domain.LinuxRouteSelection) (netip.Prefix, domain.LinuxReturnGateway, bool) {
	rangeTo := route.LastSource()
	var selected netip.Prefix
	var gateway domain.LinuxReturnGateway
	choose := func(device string, prefix netip.Prefix, via domain.LinuxReturnGateway) bool {
		if !prefix.Contains(route.Source) && (prefix.Addr().BitLen() != route.Source.BitLen() ||
			prefix.Addr().Compare(route.Source) < 0 || prefix.Addr().Compare(rangeTo) > 0) {
			return true
		}
		if selected.IsValid() || device != route.Ingress || !prefix.Contains(route.Source) || !prefix.Contains(rangeTo) {
			return false
		}
		selected, gateway = prefix, via
		return true
	}
	for _, observed := range capability.DirectRoutes {
		if !choose(observed.Interface, observed.Prefix, domain.LinuxReturnGateway{}) {
			return netip.Prefix{}, domain.LinuxReturnGateway{}, false
		}
	}
	for _, observed := range capability.RoutedRoutes {
		via := domain.LinuxReturnGateway{Gateway: observed.Gateway, GatewayPrefix: observed.GatewayPrefix}
		if !choose(observed.Interface, observed.Prefix, via) {
			return netip.Prefix{}, domain.LinuxReturnGateway{}, false
		}
	}
	return selected, gateway, selected.IsValid()
}

// Legacy plans with no frozen proof remain readable. A plan with a native
// proof must cover every remote PrepareReturn edge that depends on this scope.
func (plan LinuxStagedPlan) validReturn(tenant string, steps []domain.NativePlanStep) bool {
	if plan.Return == nil && len(plan.MeshReturn) == 0 {
		return len(plan.ReturnAttachments) == 0
	}
	if !plan.validReturnAttachments(tenant, steps) || plan.Return != nil &&
		(!plan.Return.Valid(plan.Program) || !consistentTransitLookups(plan.Return.Transit)) {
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
	var transit []domain.LinuxTransitReturnPath
	if plan.Return != nil {
		transit = plan.Return.Transit
	}
	for _, path := range transit {
		if slices.ContainsFunc(plan.Program.ManagedSources, func(source domain.LinuxForwardBlock) bool {
			return source.Interface == path.State.IngressInterfaceID && source.Source.Contains(path.Packet.Source)
		}) {
			return false // This packet could enter the managed classifier or source-drop guard.
		}
		platform := RoutePlatformOPNsense
		if path.ConsumerPlatform == "linux" {
			platform = RoutePlatformLinux
			if !validLinuxAttachmentTransit(plan, path) {
				return false
			}
		}
		consumer := mixedStageID(platform, mixedStageRef{RouteScope{path.Consumer.NodeID, path.Consumer.NamespaceID}, domain.PrepareReturn})
		if path.Consumer.TenantID != tenant || !missing[consumer] {
			return false
		}
		covered[consumer] = true
	}
	for _, path := range plan.MeshReturn {
		if !path.valid() {
			return false
		}
		for _, scope := range path.Consumers {
			platform := RoutePlatformLinux
			if path.OpenWrtConsumer != nil && scope == *path.OpenWrtConsumer {
				platform = RoutePlatformOpenWrt
			}
			consumer := mixedStageID(platform, mixedStageRef{scope, domain.PrepareReturn})
			if !missing[consumer] {
				return false
			}
			covered[consumer] = true
		}
	}
	return len(missing) == len(covered)
}

func linuxReturnRequired(scope RouteScope, steps []domain.NativePlanStep) bool {
	linux := mixedStageID(RoutePlatformLinux, mixedStageRef{scope, domain.PrepareReturn})
	return slices.ContainsFunc(steps, func(step domain.NativePlanStep) bool {
		return step.Stage == domain.PrepareReturn && slices.Contains(step.Prerequisites, linux)
	})
}

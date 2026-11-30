package domain

import "net/netip"

const LinuxLocalRouteTable = 255

// LinuxReturnProgram pins one exact native prefix for each entry in the
// staged program's ordered Routes. The reversed packet tuple and interfaces
// come from that route entry.
type LinuxReturnProgram struct {
	Table          uint32                   `json:"table"`
	Prefixes       []netip.Prefix           `json:"prefixes"`
	TransitContext string                   `json:"transitRoutingContextId,omitempty"`
	Transit        []LinuxTransitReturnPath `json:"transit,omitempty"`
	Gateways       []LinuxReturnGateway     `json:"gateways,omitempty"`
	RoutingContext string                   `json:"routingContextId,omitempty"`
}

// LinuxReturnGateway adds an explicit first hop to one local reply lookup.
// Omitting it retains the original direct-return contract.
type LinuxReturnGateway struct {
	RouteIndex    uint32       `json:"routeIndex"`
	Gateway       netip.Addr   `json:"gateway"`
	GatewayPrefix netip.Prefix `json:"gatewayPrefix"`
}

func (g LinuxReturnGateway) ValidFor(source netip.Addr) bool {
	return source.IsValid() && source.Zone() == "" && !source.Is4In6() && g.Gateway.IsValid() && g.Gateway.Zone() == "" && !g.Gateway.Is4In6() &&
		(g.Gateway.IsGlobalUnicast() || g.Gateway.IsLinkLocalUnicast()) && g.Gateway.BitLen() == source.BitLen() &&
		g.GatewayPrefix.IsValid() && g.GatewayPrefix == g.GatewayPrefix.Masked() && g.GatewayPrefix.Bits() > 0 &&
		!g.GatewayPrefix.Addr().Is4In6() && g.GatewayPrefix.Contains(g.Gateway)
}

func (proof LinuxReturnProgram) GatewayForRoute(index int) (LinuxReturnGateway, bool) {
	if index < 0 {
		return LinuxReturnGateway{}, false
	}
	for _, gateway := range proof.Gateways {
		if uint64(gateway.RouteIndex) == uint64(index) {
			return gateway, true
		}
		if uint64(gateway.RouteIndex) > uint64(index) {
			break
		}
	}
	return LinuxReturnGateway{}, false
}

func (proof LinuxReturnProgram) Valid(program LinuxRoutedProgram) bool {
	if proof.Table == 0 || proof.Table == LinuxLocalRouteTable || len(proof.Prefixes)+len(proof.Transit) == 0 ||
		len(proof.Prefixes) != len(program.Routes) || (proof.TransitContext == "") != (len(proof.Transit) == 0) ||
		len(proof.Transit) > 2048 || proof.TransitContext != "" && !validRouteStageText(proof.TransitContext) ||
		len(proof.Gateways) > len(program.Routes) || (len(proof.Gateways) == 0) != (proof.RoutingContext == "") ||
		proof.RoutingContext != "" && (!validRouteStageText(proof.RoutingContext) || proof.TransitContext != "" && proof.TransitContext != proof.RoutingContext) {
		return false
	}
	for i, gateway := range proof.Gateways {
		if uint64(gateway.RouteIndex) >= uint64(len(program.Routes)) || i > 0 && proof.Gateways[i-1].RouteIndex >= gateway.RouteIndex ||
			!gateway.ValidFor(program.Routes[gateway.RouteIndex].Source) {
			return false
		}
	}
	for i, route := range program.Routes {
		prefix := proof.Prefixes[i]
		_, via := proof.GatewayForRoute(i)
		validPrefix := ValidLinuxReturnPrefix(prefix)
		if via {
			validPrefix = ValidLinuxRoutedReturnPrefix(prefix)
		}
		if !validPrefix || !ValidLinuxUnicastRange(route.Source, route.LastSource()) || !prefix.Contains(route.Source) || !prefix.Contains(route.LastSource()) {
			return false
		}
	}
	for i, path := range proof.Transit {
		if !path.Valid(program.NodeID, proof.TransitContext) || i > 0 && proof.Transit[i-1].OrderKey() >= path.OrderKey() {
			return false
		}
	}
	return true
}

func ValidLinuxRoutedReturnPrefix(prefix netip.Prefix) bool {
	return prefix.IsValid() && prefix == prefix.Masked() && !prefix.Addr().Is4In6() &&
		(prefix.Bits() == 0 || prefix.Addr().IsGlobalUnicast())
}

func ValidLinuxReturnPrefix(prefix netip.Prefix) bool {
	address := prefix.Addr()
	return prefix.IsValid() && prefix == prefix.Masked() && prefix.Bits() > 0 &&
		!address.Is4In6() && address.IsGlobalUnicast()
}

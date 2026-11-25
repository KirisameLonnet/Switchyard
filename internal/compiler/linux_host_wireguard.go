package compiler

import (
	"net/netip"
	"slices"

	"switchyard/internal/domain"
)

func directWireGuardPathMatches(tunnel domain.LinuxWireGuardPath, path domain.PathWitnessInput, forward domain.PathHopObservation, key hostPathKey) bool {
	if key.sourceLast.IsValid() || key.destinationLast.IsValid() || forward.Selection.LinkID == "" ||
		!directWireGuardHopMatches(tunnel.Local, tunnel.Remote, forward, key.destination) {
		return false
	}
	return slices.ContainsFunc(path.ReturnHops, func(hop domain.PathHopObservation) bool {
		return hop.Selection.LinkID == forward.Selection.LinkID &&
			directWireGuardHopMatches(tunnel.Remote, tunnel.Local, hop, key.source)
	})
}

func directWireGuardHopMatches(local, remote domain.LinuxWireGuardPeer, hop domain.PathHopObservation, destination netip.Addr) bool {
	return hop.Link == domain.PathLinkWireGuard && !hop.Gateway.IsValid() && !hop.ConnectedPrefix.IsValid() &&
		hop.SelectedPrefix == netip.PrefixFrom(destination, destination.BitLen()) &&
		hop.Selection.OutgoingInterfaceID == local.Interface && hop.ReceivingInterfaceID == remote.Interface &&
		hop.OutgoingMTU == local.MTU && hop.IncomingMTU == remote.MTU &&
		slices.Equal(hop.PeerOutboundAllowed, local.AllowedIPs) && slices.Equal(hop.PeerInboundAllowed, remote.AllowedIPs)
}

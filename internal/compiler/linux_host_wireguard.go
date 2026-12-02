package compiler

import (
	"net/netip"
	"slices"

	"switchyard/internal/domain"
)

func directWireGuardPathMatches(tunnel domain.LinuxWireGuardPath, path domain.PathWitnessInput, forward domain.PathHopObservation,
	key hostPathKey, allowRange bool,
) (netip.Prefix, bool) {
	bounded := key.sourceLast.IsValid() || key.destinationLast.IsValid()
	if bounded && !allowRange || forward.Selection.LinkID == "" ||
		!directWireGuardHopMatches(tunnel.Local, tunnel.Remote, forward, key.destination, key.destinationLast, bounded) {
		return netip.Prefix{}, false
	}
	matched := slices.ContainsFunc(path.ReturnHops, func(hop domain.PathHopObservation) bool {
		return hop.Selection.LinkID == forward.Selection.LinkID &&
			directWireGuardHopMatches(tunnel.Remote, tunnel.Local, hop, key.source, key.sourceLast, bounded)
	})
	if matched && bounded {
		return forward.SelectedPrefix, true
	}
	return netip.Prefix{}, matched
}

func directWireGuardHopMatches(local, remote domain.LinuxWireGuardPeer, hop domain.PathHopObservation, first, last netip.Addr, bounded bool) bool {
	if !last.IsValid() {
		last = first
	}
	selection := hop.SelectedPrefix
	if bounded {
		if !selection.Contains(first) || !selection.Contains(last) {
			return false
		}
	} else if selection != netip.PrefixFrom(first, first.BitLen()) {
		return false
	}
	return hop.Link == domain.PathLinkWireGuard && !hop.Gateway.IsValid() && !hop.ConnectedPrefix.IsValid() &&
		hop.Selection.OutgoingInterfaceID == local.Interface && hop.ReceivingInterfaceID == remote.Interface &&
		hop.OutgoingMTU == local.MTU && hop.IncomingMTU == remote.MTU &&
		equalWireGuardFamilyPrefixes(hop.PeerOutboundAllowed, local.AllowedIPs, first.Is4()) &&
		equalWireGuardFamilyPrefixes(hop.PeerInboundAllowed, remote.AllowedIPs, first.Is4())
}

// The graph proves one address family. The native lease still carries the
// full peer configuration for verification by the node.
func equalWireGuardFamilyPrefixes(observed, configured []netip.Prefix, ipv4 bool) bool {
	for _, prefix := range configured {
		if prefix.Addr().Is4() != ipv4 {
			continue
		}
		if len(observed) == 0 || observed[0] != prefix {
			return false
		}
		observed = observed[1:]
	}
	return len(observed) == 0
}

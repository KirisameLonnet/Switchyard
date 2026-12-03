package compiler

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	"switchyard/internal/domain"
)

type OPNsenseMeshOriginCandidate struct {
	Probe   domain.OPNsenseMeshProbe
	Link    TopologyLink
	Transit []TopologyLink
	Until   time.Time
}

// FindOPNsenseMeshOrigin uses a current WireGuard adjacency to ask
// for a native route check on the origin. The adjacency alone supplies no
// forwarding, translation, or reply evidence to the release compiler.
func FindOPNsenseMeshOrigin(authority string, now time.Time, req ObservedTopologyRequest,
	role domain.RoleBindingSubject, nodes []WireGuardTopologyNode,
) (OPNsenseMeshOriginCandidate, bool) {
	var empty OPNsenseMeshOriginCandidate
	class := req.Class
	source, dest := class.Source.First, class.Destination.First
	family := domain.PathIPv6
	if source.Is4() {
		family = domain.PathIPv4
	}
	if !role.Valid() || role.SubjectID != req.SubjectID || role.TenantID != req.TenantID || role.NodeID != req.Origin.Scope.NodeID ||
		!validPacketClass(class, family) || class.Source.Last != source || class.Destination.Last != dest ||
		len(class.Protocols) != 1 || class.Ports == nil || class.Ports.First != class.Ports.Last {
		return empty, false
	}
	links, err := DiscoverWireGuardTopologyLinks(authority, req.TenantID, family, now, nodes)
	if err != nil {
		return empty, false
	}
	preferred := ""
	if req.Previous != nil && len(req.Previous.Forward) != 0 {
		preferred = req.Previous.Forward[0].LinkID
		if index := slices.IndexFunc(links, func(link TopologyLink) bool { return link.ID == preferred }); index > 0 {
			selected := links[index]
			copy(links[1:index+1], links[:index])
			links[0] = selected
		}
	}
	var ingress domain.InventoryInterface
	var sourceUntil time.Time
	exits := make(map[string]domain.InventoryInterface)
	for _, node := range nodes {
		if node.Signer.Scope != req.Origin.Scope || !node.Catalog.Complete {
			continue
		}
		for _, view := range node.Catalog.Observations {
			if view.Freshness != domain.InventoryFresh || view.LastObservation == nil {
				continue
			}
			o := view.LastObservation.Observation
			if o.Source.Kind != domain.InventoryOPNsenseConfigd || !o.FreshAt(now) {
				continue
			}
			for _, iface := range o.Snapshot.Interfaces {
				ref := domain.InventoryInterfaceReference{Scope: o.Scope, Source: o.Source, InterfaceID: iface.InterfaceID}
				if verifiedWireGuardConfirmation(authority, o, iface, ref, node.Catalog.InterfaceIdentities[ref.Digest()]) == nil {
					continue
				}
				if iface.InterfaceID == req.Origin.InterfaceID && o.Scope.IngressPointID == role.IngressPointID &&
					observedSourceIdentity(o.Snapshot.Clients, iface.InterfaceID, req.SourceCandidateID, source) {
					ingress = iface
					sourceUntil = o.Time().Add(domain.InventorySnapshotLifetime)
				}
				if iface.WireGuard != nil {
					exits[iface.InterfaceID] = iface
				}
			}
		}
	}
	if ingress.NativeName == "" {
		return empty, false
	}
	rows, err := collectObservedRoutes(authority, now, req, nodes)
	if err != nil {
		return empty, false
	}
	var direct, transit OPNsenseMeshOriginCandidate
	for _, link := range links {
		for i, peer := range link.Peers {
			reply := link.Peers[1-i]
			if peer.Local.Scope != req.Origin.Scope ||
				peer.Local == req.Origin || reply.Local == req.Exit || min(peer.MTU, reply.MTU) < req.PacketLength ||
				!peerAllows(family, peer.AllowedIPs, dest) || !peerAllows(family, reply.AllowedIPs, source) {
				continue
			}
			exit := exits[peer.Local.InterfaceID]
			ingressKey, knownIngress := strings.CutPrefix(ingress.NativeConfigID, "interfaces/")
			exitKey, knownExit := strings.CutPrefix(exit.NativeConfigID, "interfaces/")
			if !knownIngress || !knownExit {
				continue
			}
			var gateway netip.Addr
			for _, path := range exit.EgressPaths {
				addr, err := netip.ParseAddr(path.Gateway)
				if path.Family != string(family) || path.NativeDevice != exit.NativeName || path.RoutingTable != 0 || err != nil {
					continue
				}
				if gateway.IsValid() && gateway != addr {
					gateway = netip.Addr{}
					break
				}
				gateway = addr
			}
			probe := domain.OPNsenseMeshProbe{Source: domain.OPNsensePolicySource{SubjectID: domain.RoleBindingResourceID(role),
				InterfaceKey: ingressKey, Device: ingress.NativeName, Source: netip.PrefixFrom(source, source.BitLen())},
				ExitKey: exitKey, ExitDevice: exit.NativeName, Gateway: gateway, Destination: dest,
				Protocol: uint8(class.Protocols[0]), Port: class.Ports.First}
			if probe.Valid() {
				candidate := OPNsenseMeshOriginCandidate{Probe: probe, Link: link,
					Until: minTopologyDeadline(sourceUntil, minTopologyDeadline(peer.Evidence.ExpiresAt, reply.Evidence.ExpiresAt))}
				if peer.Remote.Scope == req.Exit.Scope {
					if link.ID == preferred || slices.ContainsFunc(rows, func(row observedTopologyRoute) bool {
						return row.ingress == req.Exit && row.outgoing == peer.Remote && row.sample.Source == dest &&
							row.sample.Destination == source && !row.sample.Gateway.IsValid()
					}) {
						return candidate, true
					}
					if direct.Link.ID == "" {
						direct = candidate
					}
					continue
				}
				suffix, proven := followOpenWrtMeshApproach(req, peer.Remote, family, links, rows)
				if proven {
					candidate.Transit = suffix.links
					candidate.Until = minTopologyDeadline(candidate.Until, suffix.VerifiedUntil)
				}
				if link.ID == preferred {
					return candidate, true
				}
				if proven && (transit.Link.ID == "" || len(candidate.Transit) < len(transit.Transit)) {
					transit = candidate
				}
			}
		}
	}
	if transit.Link.ID != "" {
		return transit, true
	}
	return direct, direct.Link.ID != ""
}

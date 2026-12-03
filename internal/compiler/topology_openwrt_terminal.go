package compiler

import (
	"slices"
	"time"

	"switchyard/internal/domain"
)

type OpenWrtMeshApproach struct {
	IngressNetwork string
	PeerDigest     string
	Hops           []OpenWrtMeshHop
	VerifiedUntil  time.Time
	MaxPacketBytes uint32
	links          []TopologyLink
	terminal       TopologyEndpoint
}

type OpenWrtMeshHop struct {
	From, To domain.NodeRecoveryScope
	LinkID   string
}

// OpenWrtMeshIngress finds where a source-preserving path reaches the exit
// node. It can request a native terminal check; it never supplies the missing
// terminal evidence to the release compiler.
func OpenWrtMeshIngress(authority string, now time.Time, request ObservedTopologyRequest, nodes []WireGuardTopologyNode) (OpenWrtMeshApproach, bool) {
	packet := request.Class
	if request.Origin.Scope == request.Exit.Scope || packet.Source.First != packet.Source.Last ||
		packet.Destination.First != packet.Destination.Last || len(packet.Protocols) != 1 ||
		packet.Protocols[0] != 6 && packet.Protocols[0] != 17 || packet.Ports == nil || packet.Ports.First != packet.Ports.Last {
		return OpenWrtMeshApproach{}, false
	}
	family := domain.PathIPv6
	if packet.Source.First.Is4() {
		family = domain.PathIPv4
	}
	links, err := DiscoverWireGuardTopologyLinks(authority, request.TenantID, family, now, nodes)
	if err != nil {
		return OpenWrtMeshApproach{}, false
	}
	rows, err := collectObservedRoutes(authority, now, request, nodes)
	if err != nil {
		return OpenWrtMeshApproach{}, false
	}
	approach, ok := followOpenWrtMeshApproach(request, request.Origin, family, links, rows)
	if !ok {
		return OpenWrtMeshApproach{}, false
	}
	ingress := approach.terminal
	for _, node := range nodes {
		if node.Signer.Scope != ingress.Scope {
			continue
		}
		for _, row := range node.Catalog.Observations {
			if row.Freshness != domain.InventoryFresh || row.LastObservation == nil {
				continue
			}
			o := row.LastObservation.Observation
			if o.Source.Kind != domain.InventoryOpenWrtNetifd || !o.FreshAt(now) {
				continue
			}
			for _, iface := range o.Snapshot.Interfaces {
				if iface.InterfaceID != ingress.InterfaceID || iface.WireGuard == nil {
					continue
				}
				if approach.IngressNetwork != "" && approach.IngressNetwork != iface.NativeName {
					return OpenWrtMeshApproach{}, false
				}
				approach.IngressNetwork = iface.NativeName
			}
		}
	}
	return approach, approach.IngressNetwork != "" && approach.PeerDigest != ""
}

func followOpenWrtMeshApproach(request ObservedTopologyRequest, ingress TopologyEndpoint, family domain.PathAddressFamily,
	links []TopologyLink, rows []observedTopologyRoute,
) (OpenWrtMeshApproach, bool) {
	var approach OpenWrtMeshApproach
	packet := request.Class
	visited := map[domain.NodeRecoveryScope]bool{request.Origin.Scope: ingress != request.Origin}
	for ingress.Scope != request.Exit.Scope {
		if visited[ingress.Scope] || len(visited)+1 >= MaxPathTraceStates {
			return OpenWrtMeshApproach{}, false
		}
		visited[ingress.Scope] = true
		selected := slices.IndexFunc(rows, func(row observedTopologyRoute) bool {
			return row.ingress == ingress && row.sample.Source == packet.Source.First && row.sample.Destination == packet.Destination.First
		})
		if selected < 0 {
			return OpenWrtMeshApproach{}, false
		}
		forward := rows[selected]
		back := slices.IndexFunc(rows, func(row observedTopologyRoute) bool {
			return row.ingress == forward.outgoing && row.outgoing == ingress &&
				row.sample.Source == packet.Destination.First && row.sample.Destination == packet.Source.First &&
				!row.sample.Gateway.IsValid()
		})
		if ingress == request.Origin && !forward.sourceIdentity || back < 0 ||
			forward.sample.Gateway.IsValid() && !forward.sample.MatchesSource(domain.InventoryOPNsenseConfigd) {
			return OpenWrtMeshApproach{}, false
		}
		until := minTopologyDeadline(forward.evidence.ExpiresAt, rows[back].evidence.ExpiresAt)
		var selectedPeer TopologyPeer
		var selectedLink TopologyLink
		var linkMTU uint32
		for _, link := range links {
			for i, peer := range link.Peers {
				reply := link.Peers[1-i]
				if peer.Local != forward.outgoing || peer.MTU < request.PacketLength || reply.MTU < request.PacketLength ||
					!peerAllows(family, peer.AllowedIPs, packet.Destination.First) ||
					!peerAllows(family, reply.AllowedIPs, packet.Source.First) {
					continue
				}
				if selectedLink.ID != "" {
					return OpenWrtMeshApproach{}, false
				}
				selectedPeer, selectedLink = peer, link
				linkMTU = min(peer.MTU, reply.MTU)
				until = minTopologyDeadline(until, minTopologyDeadline(peer.Evidence.ExpiresAt, reply.Evidence.ExpiresAt))
			}
		}
		if selectedLink.ID == "" {
			return OpenWrtMeshApproach{}, false
		}
		approach.Hops = append(approach.Hops, OpenWrtMeshHop{From: selectedPeer.Local.Scope, To: selectedPeer.Remote.Scope, LinkID: selectedLink.ID})
		approach.links = append(approach.links, selectedLink)
		if approach.VerifiedUntil.IsZero() {
			approach.VerifiedUntil = until
			approach.MaxPacketBytes = linkMTU
		} else {
			approach.VerifiedUntil = minTopologyDeadline(approach.VerifiedUntil, until)
			approach.MaxPacketBytes = min(approach.MaxPacketBytes, linkMTU)
		}
		approach.PeerDigest = selectedPeer.LocalKeyDigest
		ingress = selectedPeer.Remote
	}
	approach.terminal = ingress
	return approach, true
}

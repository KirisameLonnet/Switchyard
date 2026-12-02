package compiler

import (
	"cmp"
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"switchyard/internal/domain"
)

// WireGuardTopologyNode carries the independently registered signing key and
// current authorized interface catalogue for its single node namespace.
type WireGuardTopologyNode struct {
	Signer  domain.NodeRecoverySigner
	Catalog domain.InventoryCatalogView
}

// DiscoverWireGuardTopologyLinks constructs only layer-3 adjacencies. A
// caller must read the catalogues from the active authority and keep their
// authorization and inventory revisions fenced through graph preparation.
// Routes, NAT absence, return traffic and source identity still require the
// independent observations consumed by PlanTopologyPath.
func DiscoverWireGuardTopologyLinks(authorityID, tenantID string, family domain.PathAddressFamily, now time.Time, nodes []WireGuardTopologyNode) ([]TopologyLink, error) {
	if !validPlanID(authorityID) || !validPlanID(tenantID) || now.IsZero() ||
		(family != domain.PathIPv4 && family != domain.PathIPv6) {
		return nil, ErrUnverifiedPath
	}
	if len(nodes) > MaxPathTraceStates {
		return nil, ErrTopologySearchLimit
	}
	locations := map[string][]wireGuardTopologyEndpoint{}
	var epoch string
	var generation uint64
	total := 0
	seenNodes := map[domain.NodeRecoveryScope]bool{}
	for _, node := range nodes {
		scope := node.Signer.Scope
		catalog := node.Catalog
		if !validTopologyEndpoint(TopologyEndpoint{Scope: scope, InterfaceID: "node"}, tenantID) || seenNodes[scope] ||
			catalog.AuthorityEpoch == "" || catalog.AuthorityGeneration == 0 {
			return nil, ErrUnverifiedPath
		}
		seenNodes[scope] = true
		if epoch != "" && (epoch != catalog.AuthorityEpoch || generation != catalog.AuthorityGeneration) {
			return nil, ErrUnverifiedPath
		}
		epoch, generation = catalog.AuthorityEpoch, catalog.AuthorityGeneration
		if !catalog.Complete {
			continue
		}
		for _, view := range catalog.Observations {
			if view.Freshness != domain.InventoryFresh || view.LastObservation == nil {
				continue
			}
			proof := view.LastObservation
			o := proof.Observation
			if o.Scope.NodeRecoveryScope != scope ||
				o.AuthorityEpoch != epoch || o.AuthorityGeneration != generation || proof.Verify(authorityID, node.Signer) != nil {
				return nil, ErrUnverifiedPath
			}
			if !o.FreshAt(now) {
				continue
			}
			for _, item := range o.Snapshot.Interfaces {
				if item.WireGuard == nil {
					continue
				}
				total += 1 + len(item.WireGuard.Peers)
				for _, peer := range item.WireGuard.Peers {
					total += len(peer.AllowedIPs)
				}
				if total > maxTopologySearchWork {
					return nil, ErrTopologySearchLimit
				}
				ref := domain.InventoryInterfaceReference{Scope: o.Scope, Source: o.Source, InterfaceID: item.InterfaceID}
				confirmation := verifiedWireGuardConfirmation(authorityID, o, item, ref, catalog.InterfaceIdentities[ref.Digest()])
				entry := wireGuardTopologyEndpoint{
					endpoint: TopologyEndpoint{Scope: scope, InterfaceID: item.InterfaceID},
					item:     item, proof: proof, confirmation: confirmation, refDigest: ref.Digest(),
				}
				key := item.WireGuard.LocalKeyDigest
				locations[key] = append(locations[key], entry)
			}
		}
	}
	eligible := map[string]wireGuardTopologyEndpoint{}
	for key, sightings := range locations {
		if entry, ok := uniqueWireGuardEndpoint(sightings, family); ok {
			eligible[key] = entry
		}
	}
	result := []TopologyLink{}
	allowedTables := map[string]map[string][]netip.Prefix{}
	effective := func(endpoint wireGuardTopologyEndpoint, remote string) ([]netip.Prefix, error) {
		key := endpoint.item.WireGuard.LocalKeyDigest
		table, found := allowedTables[key]
		if !found {
			var err error
			table, err = effectiveWireGuardAllowedIPs(endpoint.item.WireGuard.Peers, eligible, family)
			if err != nil {
				return nil, err
			}
			allowedTables[key] = table
		}
		return table[remote], nil
	}
	for key, a := range eligible {
		for _, peer := range a.item.WireGuard.Peers {
			other := peer.PublicKeyDigest
			if key >= other {
				continue
			}
			b, ok := eligible[other]
			if !ok || a.endpoint.Scope.NodeID == b.endpoint.Scope.NodeID {
				continue
			}
			reverseIndex, found := slices.BinarySearchFunc(b.item.WireGuard.Peers, key, func(p domain.InventoryWireGuardPeer, digest string) int {
				return cmp.Compare(p.PublicKeyDigest, digest)
			})
			if !found || !recentTopologyHandshake(peer, now) || !recentTopologyHandshake(b.item.WireGuard.Peers[reverseIndex], now) {
				continue
			}
			left, err := effective(a, other)
			if err != nil {
				return nil, err
			}
			right, err := effective(b, key)
			if err != nil {
				return nil, err
			}
			if len(left) == 0 || len(right) == 0 {
				continue
			}
			pair := [2]TopologyPeer{a.topologyPeer(peer, b.endpoint, left), b.topologyPeer(b.item.WireGuard.Peers[reverseIndex], a.endpoint, right)}
			if compareTopologyEndpoint(pair[0].Local, pair[1].Local) > 0 {
				pair[0], pair[1] = pair[1], pair[0]
			}
			raw, _ := json.Marshal([2]TopologyEndpoint{pair[0].Local, pair[1].Local})
			result = append(result, TopologyLink{ID: "wireguard-" + policyDigest(raw), Kind: domain.PathLinkWireGuard, Family: family, Peers: pair})
			total += len(left) + len(right)
			if total > maxTopologySearchWork || len(result) > MaxPathTraceSelections {
				return nil, ErrTopologySearchLimit
			}
		}
	}
	slices.SortFunc(result, func(a, b TopologyLink) int { return cmp.Compare(a.ID, b.ID) })
	return result, nil
}

type wireGuardTopologyEndpoint struct {
	endpoint     TopologyEndpoint
	item         domain.InventoryInterface
	proof        *domain.SignedInventoryObservation
	confirmation *domain.InventoryInterfaceConfirmation
	refDigest    string
}

func verifiedWireGuardConfirmation(authorityID string, o domain.InventoryObservation, item domain.InventoryInterface, ref domain.InventoryInterfaceReference, identity domain.InventoryInterfaceIdentityView) *domain.InventoryInterfaceConfirmation {
	c := identity.Confirmation
	if identity.State != domain.InventoryIdentityConfirmed || c == nil || !c.Valid() || c.Reference != ref ||
		c.AuthorityID != authorityID || c.AuthorityEpoch != o.AuthorityEpoch || c.AuthorityGeneration != o.AuthorityGeneration ||
		c.BootID != o.BootID || c.NativeConfigID != item.NativeConfigID || c.NativeVersion != o.Snapshot.NativeVersion ||
		c.ObservationSequence > o.Sequence {
		return nil
	}
	return c
}

func uniqueWireGuardEndpoint(sightings []wireGuardTopologyEndpoint, family domain.PathAddressFamily) (wireGuardTopologyEndpoint, bool) {
	anchor := sightings[0]
	var selected wireGuardTopologyEndpoint
	for _, entry := range sightings {
		if entry.endpoint != anchor.endpoint || entry.proof.Observation.BootID != anchor.proof.Observation.BootID ||
			entry.item.NativeConfigID != anchor.item.NativeConfigID || entry.item.MTU != anchor.item.MTU ||
			entry.item.Link != anchor.item.Link || !slices.Equal(entry.item.AddressFamilies, anchor.item.AddressFamilies) ||
			!equalWireGuardPeers(entry.item.WireGuard.Peers, anchor.item.WireGuard.Peers) {
			return wireGuardTopologyEndpoint{}, false
		}
		at := entry.proof.Observation.Time()
		if entry.confirmation != nil && (selected.proof == nil || at.After(selected.proof.Observation.Time()) ||
			at.Equal(selected.proof.Observation.Time()) && entry.refDigest < selected.refDigest) {
			selected = entry
		}
	}
	// A Unix WireGuard interface can report UNKNOWN carrier despite being
	// administratively up. The collector requires FlagUp before attaching any
	// peer evidence, and topology still requires fresh handshakes both ways.
	minMTU := uint32(68)
	if family == domain.PathIPv6 {
		minMTU = 1280
	}
	ok := selected.proof != nil && validTopologyEndpoint(selected.endpoint, selected.endpoint.Scope.TenantID) &&
		selected.item.Link != domain.InventoryLinkDown && selected.item.MTU >= minMTU && selected.item.MTU <= 65535 &&
		slices.Contains(selected.item.AddressFamilies, string(family))
	return selected, ok
}

func equalWireGuardPeers(a, b []domain.InventoryWireGuardPeer) bool {
	return slices.EqualFunc(a, b, func(x, y domain.InventoryWireGuardPeer) bool {
		return x.PublicKeyDigest == y.PublicKeyDigest && slices.Equal(x.AllowedIPs, y.AllowedIPs)
	})
}

func compareTopologyEndpoint(a, b TopologyEndpoint) int {
	return cmp.Or(cmp.Compare(a.Scope.NodeID, b.Scope.NodeID), cmp.Compare(a.Scope.NamespaceID, b.Scope.NamespaceID),
		cmp.Compare(a.InterfaceID, b.InterfaceID))
}

func recentTopologyHandshake(peer domain.InventoryWireGuardPeer, now time.Time) bool {
	at := time.Unix(peer.LastHandshakeUnix, 0)
	return peer.LastHandshakeUnix > 0 && !at.After(now.Add(2*time.Second)) && at.Add(domain.InventoryWireGuardHandshakeLifetime).After(now)
}

func (a wireGuardTopologyEndpoint) topologyPeer(peer domain.InventoryWireGuardPeer, remote TopologyEndpoint, allowed []netip.Prefix) TopologyPeer {
	o := a.proof.Observation
	expires := time.Unix(peer.LastHandshakeUnix, 0).Add(domain.InventoryWireGuardHandshakeLifetime)
	if snapshotExpiry := o.Time().Add(domain.InventorySnapshotLifetime); snapshotExpiry.Before(expires) {
		expires = snapshotExpiry
	}
	frozen, _ := json.Marshal(struct {
		Observation  *domain.SignedInventoryObservation
		Confirmation *domain.InventoryInterfaceConfirmation
	}{a.proof, a.confirmation})
	return TopologyPeer{
		Local: a.endpoint, Remote: remote, MTU: a.item.MTU, LocalKeyDigest: a.item.WireGuard.LocalKeyDigest,
		PeerKeyDigest: peer.PublicKeyDigest, AllowedIPs: allowed, Evidence: TopologyEvidence{
			Snapshot: domain.PathSnapshotRef{SourceID: "inventory-wireguard-" + a.refDigest,
				Version: o.BootID + "/" + strconv.FormatUint(o.Sequence, 10) + "/" + strconv.FormatUint(a.confirmation.Revision, 10),
				Digest:  policyDigest(frozen)},
			ExpiresAt: expires,
		},
	}
}

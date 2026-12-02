package etcd

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// readNativeEgressSelection returns evidence with the comparisons needed to
// pin the active signer, boot, observation and explicit interface confirmation
// in a final write. The caller supplies independently authorized write and
// observation-read checks for that transaction. This is not an install lease.
func (s *Store) readNativeEgressSelection(ctx context.Context, selection domain.InventoryEgressSelection) (domain.InventoryEgressSelectionProof, []clientv3.Cmp, error) {
	return s.readEgressPathEvidence(ctx, selection, true)
}

// Registration checks the exact observation chosen in the browser. Resolving
// the saved path later checks its IDs against a newer fresh observation.
func (s *Store) readEgressPathEvidence(ctx context.Context, selection domain.InventoryEgressSelection, exactObservation bool) (domain.InventoryEgressSelectionProof, []clientv3.Cmp, error) {
	var empty domain.InventoryEgressSelectionProof
	if s == nil || s.writer == nil || ctx == nil || !selection.Valid() {
		return empty, nil, controller.ErrInvalidRequest
	}
	ref := selection.Interface
	signer, enrollment, err := s.activeInventorySigner(ctx, ref.Scope.NodeRecoveryScope)
	if errors.Is(err, domain.ErrNodeEnrollmentDenied) || errors.Is(err, domain.ErrInventoryObservation) {
		return empty, nil, controller.ErrPlanConflict
	}
	if err != nil {
		return empty, nil, err
	}
	stream, err := s.readInventoryStream(ctx, inventoryKeys(s.root, ref.Scope, ref.Source), ref.Scope, ref.Source, signer)
	if errors.Is(err, errInventoryCAS) {
		return empty, nil, controller.ErrPlanConflict
	}
	if err != nil {
		return empty, nil, err
	}
	confirmation, err := s.readInventoryInterfaceConfirmation(ctx, ref)
	if errors.Is(err, errInventoryCAS) {
		return empty, nil, controller.ErrPlanConflict
	}
	if err != nil {
		return empty, nil, err
	}
	view := inventoryConfirmationObservation(stream, s.writer.head)
	identity, err := domain.AssessInventoryInterfaceIdentity(ref, view, confirmation.confirmation, time.Now())
	if err != nil {
		return empty, nil, controller.ErrOutcomeUnknown
	}
	if identity.State != domain.InventoryIdentityConfirmed || identity.Confirmation.Revision != selection.ConfirmationRevision {
		return empty, nil, controller.ErrPlanConflict
	}
	encoded, err := json.Marshal(view.LastObservation)
	if err != nil || exactObservation && digestBytes(encoded) != selection.ObservationSHA256 {
		return empty, nil, controller.ErrPlanConflict
	}
	o := view.LastObservation.Observation
	for _, item := range o.Snapshot.Interfaces {
		if item.InterfaceID != ref.InterfaceID {
			continue
		}
		if !exactObservation && item.Link == domain.InventoryLinkDown {
			break
		}
		var paths []domain.InventoryEgressPath
		var family string
		for _, path := range item.EgressPaths {
			if !slices.Contains(selection.PathIDs, path.ObservationID(ref)) {
				continue
			}
			if !exactObservation && item.Link != domain.InventoryLinkUp && !verifiedEgressTunnelPeer(item.WireGuard, path.Gateway, time.Now()) {
				continue
			}
			if family == path.Family {
				return empty, nil, controller.ErrInvalidRequest
			}
			family = path.Family
			paths = append(paths, path)
		}
		if len(paths) != len(selection.PathIDs) {
			break
		}
		selection.ObservationSHA256 = digestBytes(encoded)
		proof := domain.InventoryEgressSelectionProof{Selection: selection, ObservedAt: o.ObservedAt, NativeName: item.NativeName, NativeConfigurationID: item.NativeConfigID, Paths: paths}
		checks := append(stream.conditions, confirmation.conditions...)
		return proof, append(checks, enrollment...), nil
	}
	return empty, nil, controller.ErrPlanConflict
}

// Some tunnel interfaces have no media status. A recent native handshake
// from the peer actually selected by AllowedIPs can verify the next hop.
func verifiedEgressTunnelPeer(tunnel *domain.InventoryWireGuardInterface, gateway string, now time.Time) bool {
	address, err := netip.ParseAddr(gateway)
	return err == nil && verifiedInventoryTunnelPeer(tunnel, address, now) != nil
}

func verifiedInventoryTunnelPeer(tunnel *domain.InventoryWireGuardInterface, address netip.Addr, now time.Time) *domain.InventoryWireGuardPeer {
	if tunnel == nil {
		return nil
	}
	bits := -1
	var selected *domain.InventoryWireGuardPeer
	for i := range tunnel.Peers {
		peer := &tunnel.Peers[i]
		for _, prefix := range peer.AllowedIPs {
			if !prefix.Contains(address) {
				continue
			}
			if prefix.Bits() > bits {
				bits, selected = prefix.Bits(), peer
			} else if prefix.Bits() == bits && selected != peer {
				selected = nil
			}
		}
	}
	if selected == nil || selected.LastHandshakeUnix == 0 {
		return nil
	}
	at := time.Unix(selected.LastHandshakeUnix, 0)
	if at.After(now.Add(2*time.Second)) || !at.Add(domain.InventoryWireGuardHandshakeLifetime).After(now) {
		return nil
	}
	return selected
}

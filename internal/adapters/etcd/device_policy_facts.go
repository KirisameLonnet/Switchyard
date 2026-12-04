package etcd

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"slices"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// pinDevicePolicyFacts proves that the registered client still owns the
// observed host addresses on the selected, confirmed native attachment. The
// returned guards belong in the transaction that publishes the deployment.
func (s *Store) pinDevicePolicyFacts(ctx context.Context, version domain.RoleBindingVersion) (compiler.DevicePolicyBinding, []clientv3.Cmp, error) {
	binding, err := version.Intent.Canonical()
	if err != nil || !binding.Managed || binding.Management.Visibility != domain.SubjectIndividual || version.Revision == 0 {
		return compiler.DevicePolicyBinding{}, nil, domain.ErrRoleBindingFacts
	}
	native, guards, err := s.pinDevicePolicySource(ctx, binding.Management.Interface.Scope.NodeRecoveryScope, binding.Subject, binding.Management)
	if err != nil {
		return compiler.DevicePolicyBinding{}, nil, err
	}
	native.Version = version
	return native, guards, nil
}

// A target check uses the registered device's current attachment. A subsequent
// binding must also match the exact attachment and revision the user selected.
func (s *Store) pinDevicePolicySource(ctx context.Context, scope domain.NodeRecoveryScope, subject domain.RoleBindingSubject,
	selection *domain.RoleBindingManagement,
) (compiler.DevicePolicyBinding, []clientv3.Cmp, error) {
	var empty compiler.DevicePolicyBinding
	role, guards, err := s.readRegisteredDevicePolicyRole(ctx, scope, subject)
	if err != nil {
		return empty, nil, err
	}
	point := domain.InventoryObservationScope{NodeRecoveryScope: scope, IngressPointID: subject.IngressPointID}
	source := role.Discovery.Source
	signer, issuer, err := s.activeInventorySigner(ctx, scope)
	if err != nil {
		return empty, nil, err
	}
	stream, err := s.readInventoryStream(ctx, inventoryKeys(s.root, point, source), point, source, signer)
	if err != nil {
		return empty, nil, err
	}
	view := inventoryConfirmationObservation(stream, s.writer.head)
	if view.LastObservation == nil {
		return empty, nil, domain.ErrRoleBindingFacts
	}
	snapshot := view.LastObservation.Observation.Snapshot
	if snapshot.Clients == nil || !snapshot.Clients.Complete {
		return empty, nil, domain.ErrRoleBindingFacts
	}
	for _, device := range snapshot.Clients.Clients {
		if device.CandidateID != role.Discovery.CandidateID {
			continue
		}
		reference := domain.InventoryInterfaceReference{Scope: point, Source: source, InterfaceID: device.InterfaceID}
		if device.Visibility != domain.SubjectIndividual || device.State == "conflict" ||
			domain.InventoryClientFingerprint(point, source, device) != device.CandidateID ||
			selection != nil && selection.Interface != reference {
			return empty, nil, domain.ErrRoleBindingFacts
		}
		index := slices.IndexFunc(snapshot.Interfaces, func(item domain.InventoryInterface) bool {
			return item.InterfaceID == reference.InterfaceID
		})
		if index < 0 {
			return empty, nil, domain.ErrRoleBindingFacts
		}
		attachment := snapshot.Interfaces[index]
		if attachment.NativeName == "" || attachment.Link == domain.InventoryLinkDown {
			return empty, nil, domain.ErrRoleBindingFacts
		}
		confirmation, err := s.readInventoryInterfaceConfirmation(ctx, reference)
		if err != nil {
			return empty, nil, err
		}
		now := time.Now()
		identity, err := domain.AssessInventoryInterfaceIdentity(reference, view, confirmation.confirmation, now)
		if err != nil || identity.State != domain.InventoryIdentityConfirmed || confirmation.confirmation == nil ||
			selection != nil && selection.ConfirmationRevision != confirmation.confirmation.Revision {
			return empty, nil, domain.ErrRoleBindingFacts
		}
		sources := make([]netip.Prefix, 0, len(device.Addresses))
		for _, address := range device.Addresses {
			prefix, err := netip.ParsePrefix(address)
			if err != nil || prefix.Bits() != prefix.Addr().BitLen() || !prefix.Addr().IsGlobalUnicast() || prefix.Addr().Is4In6() {
				return empty, nil, domain.ErrRoleBindingFacts
			}
			sources = append(sources, prefix)
		}
		if attachment.Link != domain.InventoryLinkUp && !verifiedDevicePolicyTunnelClient(attachment.WireGuard, device, sources, now) {
			return empty, nil, domain.ErrRoleBindingFacts
		}
		guards = append(guards, issuer...)
		guards = append(guards, stream.conditions...)
		guards = append(guards, confirmation.conditions...)
		return compiler.DevicePolicyBinding{NativeDevice: attachment.NativeName,
			NativeInterfaceKey: attachment.NativeConfigID, Sources: sources}, guards, nil
	}
	return empty, nil, domain.ErrRoleBindingFacts
}

func verifiedDevicePolicyTunnelClient(tunnel *domain.InventoryWireGuardInterface, device domain.InventoryClient, addresses []netip.Prefix, now time.Time) bool {
	if device.Kind != "wireguard" || len(addresses) == 0 {
		return false
	}
	public, err := base64.StdEncoding.Strict().DecodeString(device.LocalKey)
	if err != nil || len(public) != 32 {
		return false
	}
	digest := sha256.Sum256(public)
	identity := hex.EncodeToString(digest[:])
	for _, address := range addresses {
		peer := verifiedInventoryTunnelPeer(tunnel, address.Addr(), now)
		if peer == nil || peer.PublicKeyDigest != identity {
			return false
		}
	}
	return true
}

// A role can be unbound while its device is offline. Its exact registration
// and namespace still participate in the final compare-and-swap.
func (s *Store) readRegisteredDevicePolicyRole(ctx context.Context, scope domain.NodeRecoveryScope, subject domain.RoleBindingSubject) (IngressSubjectRegistration, []clientv3.Cmp, error) {
	var empty IngressSubjectRegistration
	roleKey, reservationKey := ingressSubjectKeys(s.root, subject.TenantID, subject.SubjectID)
	reply, err := s.txn(ctx).Then(clientv3.OpGet(roleKey), clientv3.OpGet(reservationKey)).Commit()
	if err != nil {
		return empty, nil, controller.ErrOutcomeUnknown
	}
	rows, err := transactionReads(reply.Responses, 2)
	if err != nil {
		return empty, nil, controller.ErrOutcomeUnknown
	}
	if rows[0] == nil && rows[1] == nil {
		return empty, nil, controller.ErrIntentNotFound
	}
	role, err := decodeIngressSubject(rows[0], rows[1], subject.TenantID, subject.SubjectID)
	if err != nil {
		return empty, nil, err
	}
	if role.NodeID != subject.NodeID || role.NodeID != scope.NodeID || role.TenantID != scope.TenantID ||
		role.IngressPointID != subject.IngressPointID || role.Discovery == nil || role.Discovery.NamespaceID != scope.NamespaceID {
		return empty, nil, domain.ErrRoleBindingFacts
	}
	return *role, []clientv3.Cmp{recordCondition(roleKey, rows[0]), recordCondition(reservationKey, rows[1])}, nil
}

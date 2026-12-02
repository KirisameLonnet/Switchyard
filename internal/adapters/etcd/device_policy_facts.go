package etcd

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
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
	var empty compiler.DevicePolicyBinding
	subject, reference := binding.Subject, binding.Management.Interface
	role, guards, err := s.readRegisteredDevicePolicyRole(ctx, reference.Scope.NodeRecoveryScope, subject)
	if err != nil {
		return empty, nil, err
	}
	if role.Discovery.Source != reference.Source {
		return empty, nil, domain.ErrRoleBindingFacts
	}
	signer, issuer, err := s.activeInventorySigner(ctx, reference.Scope.NodeRecoveryScope)
	if err != nil {
		return empty, nil, err
	}
	stream, err := s.readInventoryStream(ctx, inventoryKeys(s.root, reference.Scope, reference.Source), reference.Scope, reference.Source, signer)
	if err != nil {
		return empty, nil, err
	}
	confirmation, err := s.readInventoryInterfaceConfirmation(ctx, reference)
	if err != nil {
		return empty, nil, err
	}
	view := inventoryConfirmationObservation(stream, s.writer.head)
	if err := domain.ValidateRoleBindingIdentity(binding, view, confirmation.confirmation, time.Now()); err != nil {
		return empty, nil, err
	}
	snapshot := view.LastObservation.Observation.Snapshot
	if snapshot.Clients == nil || !snapshot.Clients.Complete {
		return empty, nil, domain.ErrRoleBindingFacts
	}
	var attachment domain.InventoryInterface
	for _, item := range snapshot.Interfaces {
		if item.InterfaceID == reference.InterfaceID {
			attachment = item
			break
		}
	}
	if attachment.NativeName == "" || attachment.Link == domain.InventoryLinkDown {
		return empty, nil, domain.ErrRoleBindingFacts
	}
	for _, device := range snapshot.Clients.Clients {
		if device.CandidateID != role.Discovery.CandidateID {
			continue
		}
		if device.InterfaceID != reference.InterfaceID || device.Visibility != domain.SubjectIndividual ||
			device.State == "conflict" || domain.InventoryClientFingerprint(reference.Scope, reference.Source, device) != device.CandidateID {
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
		if attachment.Link != domain.InventoryLinkUp && !verifiedDevicePolicyTunnelClient(attachment.WireGuard, device, sources, time.Now()) {
			return empty, nil, domain.ErrRoleBindingFacts
		}
		guards = append(guards, issuer...)
		guards = append(guards, stream.conditions...)
		guards = append(guards, confirmation.conditions...)
		return compiler.DevicePolicyBinding{Version: version, NativeDevice: attachment.NativeName,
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

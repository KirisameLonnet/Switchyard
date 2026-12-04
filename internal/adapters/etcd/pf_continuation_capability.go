package etcd

import (
	"context"
	"errors"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// CheckDevicePolicyPFContinuation checks the enrolled target and the subject's
// signed source before the editor can offer a PF continuation. It is read-only.
func (s *Store) CheckDevicePolicyPFContinuation(ctx context.Context, request controller.AtomicCommit,
	scope domain.NodeRecoveryScope, subject domain.RoleBindingSubject,
) error {
	if !validPolicyPreparationScope(request) || scope.TenantID != request.TenantID ||
		subject.TenantID != scope.TenantID || subject.NodeID != scope.NodeID || !subject.Valid() {
		return controller.ErrInvalidRequest
	}
	if scope.NamespaceID != "root" || request.ResourceID != domain.EnrolledPolicyTargetResourceID(scope) {
		return nil
	}
	keys := keysFor(s.root, request, 0, "")
	nodeKey := devicePolicyTargetNodeKey(s.root, scope)
	rows, err := s.readAuthorizedWorkRanges(ctx, request, keys, nil, []clientv3.Op{clientv3.OpGet(nodeKey)})
	if err != nil {
		return err
	}
	target := oneWorkListRow(rows[0])
	owner, valid := decodeDevicePolicyTargetOwner(target, scope)
	if !valid || owner.ResourceID != request.ResourceID {
		return nil
	}
	pins, matched, err := s.pinSealedDevicePolicyTarget(ctx, request, scope, false)
	if err != nil || !matched {
		return err
	}
	meshPins, active, err := s.pinActiveMeshDeviceSource(ctx, request, scope, subject)
	if errors.Is(err, ErrDevicePolicyTargetOccupied) && active {
		// A subject already owned by the mesh is still managed by that
		// editor. Its ordinary target and overlap checks remain in force.
		return nil
	}
	if err != nil || !active {
		return err
	}
	_, capabilityPins, err := s.pinPFContinuationCapability(ctx, scope, subject)
	if errors.Is(err, domain.ErrPFContinuationCapability) {
		return controller.RejectCompilation(err)
	}
	if err != nil {
		return err
	}
	pins = append(pins, meshPins...)
	pins = append(pins, capabilityPins...)
	pins = append(pins, recordCondition(nodeKey, target))
	_, err = s.readAuthorizedWorkRanges(ctx, request, keys, uniqueDevicePolicyGuards(pins), nil)
	return err
}

// The same registered reporter that proves this role's native attachment
// supplies the capability. Both its signature and its exact stream head
// must remain valid when a preparation or assignment is recorded.
func (s *Store) pinPFContinuationCapability(ctx context.Context, scope domain.NodeRecoveryScope, subject domain.RoleBindingSubject,
) (domain.SignedInventoryObservation, []clientv3.Cmp, error) {
	var empty domain.SignedInventoryObservation
	role, pins, err := s.readRegisteredDevicePolicyRole(ctx, scope, subject)
	if err != nil {
		return empty, nil, err
	}
	if role.Discovery.Source.Kind != domain.InventoryOPNsenseConfigd {
		return empty, nil, domain.ErrPFContinuationCapability
	}
	signer, signerPins, err := s.activeInventorySigner(ctx, scope)
	if err != nil {
		return empty, nil, err
	}
	point := domain.InventoryObservationScope{NodeRecoveryScope: scope, IngressPointID: subject.IngressPointID}
	source := role.Discovery.Source
	stream, err := s.readInventoryStream(ctx, inventoryKeys(s.root, point, source), point, source, signer)
	if err != nil {
		return empty, nil, err
	}
	head := s.writer.head
	if err := domain.CheckPFContinuationCapability(stream.last, signer, head.AuthorityID, head.Epoch, head.Generation, time.Now()); err != nil {
		return empty, nil, err
	}
	pins = append(pins, signerPins...)
	return stream.last, append(pins, stream.conditions...), nil
}

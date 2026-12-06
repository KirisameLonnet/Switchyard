package etcd

import (
	"context"
	"errors"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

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
		logPFContinuationRejection(ctx, "non-opnsense-source", formatEtcdNodeScope(scope, "subject", subject.SubjectID), "", domain.ErrPFContinuationCapability)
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
		logPFContinuationRejection(ctx, "capability-check-failed", formatEtcdNodeScope(scope, "subject", subject.SubjectID), "", err)
		return empty, nil, err
	}
	pins = append(pins, signerPins...)
	return stream.last, append(pins, stream.conditions...), nil
}

func publicPFContinuationError(err error) error {
	var reason domain.PFContinuationReason
	if errors.As(err, &reason) {
		return controller.RejectCompilation(reason)
	}
	return err
}

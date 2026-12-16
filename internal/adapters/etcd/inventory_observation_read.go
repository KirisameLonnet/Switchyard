package etcd

import (
	"context"
	"errors"
	"math"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// LookupAuthorizedInventoryObservation linearizes the read against both the
// exact authorization fence and every observation/boot record used to derive
// freshness. Prior partial reads cannot survive revocation or a new boot.
func (s *Store) LookupAuthorizedInventoryObservation(ctx context.Context, scope domain.InventoryObservationScope,
	source domain.InventorySource, actor string, fence domain.AuthFencePreconditions,
) (domain.InventoryObservationView, error) {
	unknown := domain.InventoryObservationView{Freshness: domain.InventoryUnknown}
	if s == nil || s.writer == nil || ctx == nil {
		return unknown, controller.ErrOutcomeUnknown
	}
	if !scope.Valid() || !source.Valid() || !sandboxNodeID(actor) {
		return unknown, controller.ErrInvalidRequest
	}
	signer, identityChecks, active, err := s.inventoryObservationSigner(ctx, scope.NodeRecoveryScope)
	if err != nil {
		if errors.Is(err, domain.ErrNodeEnrollmentDenied) {
			return unknown, controller.ErrInvalidRequest
		}
		return unknown, err
	}
	if fence.TenantID != scope.TenantID || fence.AuthorityEpoch != s.writer.head.Epoch ||
		fence.FenceRevision == 0 || fence.FenceRevision > math.MaxInt64 || fence.EpochRevision == 0 || fence.EpochRevision > math.MaxInt64 {
		return unknown, controller.ErrAuthorizationUnknown
	}
	request := controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: scope.NodeID, ActorID: actor, AuthorizationFence: fence}
	keys := keysFor(s.root, request, 0, "")
	stream, err := s.readInventoryStream(ctx, inventoryKeys(s.root, scope, source), scope, source, signer)
	if errors.Is(err, errInventoryCAS) {
		return unknown, controller.ErrAuthorizationChanged
	}
	if err != nil {
		return unknown, err
	}
	checks := append(s.authConditions(keys, fence), stream.conditions...)
	checks = append(checks, identityChecks...)
	view, err := s.txn(ctx).If(checks...).Then(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch)).Commit()
	if err != nil {
		return unknown, controller.ErrOutcomeUnknown
	}
	if !view.Succeeded {
		// The query retries from authentication facts even if only the
		// inventory changed; it never serves an earlier unpinned view.
		return unknown, controller.ErrAuthorizationChanged
	}
	rows, err := transactionReads(view.Responses, 2)
	if err != nil || !validFence(rows[0], rows[1], request) {
		return unknown, controller.ErrAuthorizationUnknown
	}
	if stream.current == nil {
		return unknown, nil
	}
	result := domain.InventoryObservationView{Freshness: domain.InventoryStale, LastObservation: &stream.last}
	if active && stream.nodeBoot.BootID == stream.last.Observation.BootID && inventoryActiveEpoch(stream.last.Observation, s.writer.head) && stream.last.Observation.FreshAt(time.Now()) {
		result.Freshness = domain.InventoryFresh
	}
	return result, nil
}

func (s *Store) LookupNodeInventoryCursor(ctx context.Context, scope domain.InventoryObservationScope, source domain.InventorySource) (domain.InventoryObservationCursor, error) {
	var empty domain.InventoryObservationCursor
	if s == nil || s.writer == nil || ctx == nil || !scope.Valid() || !source.Valid() {
		return empty, domain.ErrInventoryObservation
	}
	signer, found := s.writer.head.routedSigner(scope.NodeRecoveryScope)
	if !found {
		return empty, domain.ErrInventoryObservation
	}
	return s.lookupInventoryCursor(ctx, scope, source, signer, nil)
}

func (s *Store) LookupEnrolledNodeInventoryCursor(ctx context.Context, certificateSHA256 string, scope domain.InventoryObservationScope, source domain.InventorySource) (domain.InventoryObservationCursor, error) {
	var empty domain.InventoryObservationCursor
	record, checks, err := s.servedEnrollmentForCertificate(ctx, certificateSHA256)
	if err != nil {
		return empty, err
	}
	if !scope.Valid() || !source.Valid() || record.Scope != scope.NodeRecoveryScope ||
		record.CurrentCertificate.SHA256() != certificateSHA256 || !record.Spec.Platform.AcceptsSource(source.Kind) {
		return empty, domain.ErrNodeEnrollmentDenied
	}
	return s.lookupInventoryCursor(ctx, scope, source, record.ReceiptSigner(), checks)
}

func (s *Store) lookupInventoryCursor(ctx context.Context, scope domain.InventoryObservationScope, source domain.InventorySource,
	signer domain.NodeRecoverySigner, identityChecks []clientv3.Cmp,
) (domain.InventoryObservationCursor, error) {
	var empty domain.InventoryObservationCursor
	keys := inventoryKeys(s.root, scope, source)
	for range 3 {
		stream, err := s.readInventoryStream(ctx, keys, scope, source, signer)
		if errors.Is(err, errInventoryCAS) {
			continue
		}
		if err != nil {
			return empty, err
		}
		view, err := s.txn(ctx).If(append(stream.conditions, identityChecks...)...).Then(clientv3.OpGet(keys.nodeBoot)).Commit()
		if err != nil {
			return empty, err
		}
		if !view.Succeeded {
			continue
		}
		result := domain.InventoryObservationCursor{NodeBootID: stream.nodeBoot.BootID, PreviousNodeBootID: stream.nodeBoot.PreviousBootID}
		if stream.current != nil {
			result.LastObservation = &stream.last
		}
		return result, nil
	}
	return empty, ErrInventoryState
}

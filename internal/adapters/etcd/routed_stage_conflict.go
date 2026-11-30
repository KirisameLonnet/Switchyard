package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

func routeStageConflictKey(root string, target domain.RouteStageIdentity, fence uint64) string {
	return routeStageGenerationKey(root, target.Scope, fence) + "/conflicts/" + component(target.StepID)
}

func routeStageConflictHistoryKey(key string, raw []byte) string {
	return key + "/history/" + digestBytes(raw)
}

func laterRouteStageEvent(observed, previous string) bool {
	current, err := time.Parse(time.RFC3339Nano, observed)
	old, oldErr := time.Parse(time.RFC3339Nano, previous)
	return err == nil && oldErr == nil && current.After(old)
}

func readRouteStageConflict(row, confirmed *mvccpb.KeyValue, proof domain.SignedRouteStageReceipt,
	head WriterHead,
) (domain.SignedRouteStageConflict, bool) {
	var conflict domain.SignedRouteStageConflict
	signer, found := head.routedSigner(proof.Receipt.Permit.Target.Scope)
	if !found || !durableAuthRecord(row, routeStageObservationLimit) || confirmed == nil || row.ModRevision <= confirmed.ModRevision ||
		decode(row.Value, &conflict) != nil || conflict.Verify(signer) != nil || !conflict.Observation.Matches(proof) {
		return conflict, false
	}
	raw, err := json.Marshal(conflict)
	return conflict, err == nil && bytes.Equal(raw, row.Value)
}

func (s *Store) pinRouteStageConflictHistory(ctx context.Context, key string, row *mvccpb.KeyValue) (clientv3.Cmp, error) {
	history := routeStageConflictHistoryKey(key, row.Value)
	view, err := s.txn(ctx).If(recordCondition(key, row)).Then(clientv3.OpGet(history)).Commit()
	if err != nil {
		return clientv3.Cmp{}, err
	}
	records, err := transactionReads(view.Responses, 1)
	if err != nil || !view.Succeeded || !sameDurableAssignment(row, records[0]) {
		return clientv3.Cmp{}, domain.ErrRouteStageConflict
	}
	return recordCondition(history, records[0]), nil
}

// RecordRouteStageConflict withdraws effective readiness while retaining the
// original receipt and dependency identity. A newer positive measurement can
// clear this event; replay of its immutable history never withdraws again.
func (s *Store) RecordRouteStageConflict(ctx context.Context, signed domain.SignedRouteStageConflict) error {
	if s == nil || s.writer == nil || ctx == nil {
		return domain.ErrRouteStageConflict
	}
	head, o := s.writer.head, signed.Observation
	signer, found := head.routedSigner(o.Target.Scope)
	if !found || signed.Verify(signer) != nil {
		return domain.ErrRouteStageConflict
	}
	raw, err := json.Marshal(signed)
	if err != nil || len(raw) > routeStageObservationLimit {
		return domain.ErrRouteStageConflict
	}
	for range routeStageCompareAttempts {
		retry, err := s.recordRouteStageConflict(ctx, o, raw)
		if !retry {
			return err
		}
	}
	return domain.ErrRouteStageConflict
}

func (s *Store) recordRouteStageConflict(ctx context.Context, o domain.RouteStageConflict, raw []byte) (bool, error) {
	issued, err := s.readRouteStageOperation(ctx, o.Target, o.OperationID)
	if err != nil {
		return false, err
	}
	key := routeStageConflictKey(s.root, o.Target, issued.Permit.Assignment.Fence)
	history := routeStageConflictHistoryKey(key, raw)
	view, err := s.txn(ctx).Then(clientv3.OpGet(history)).Commit()
	if err != nil {
		return false, err
	}
	rows, err := transactionReads(view.Responses, 1)
	if err != nil {
		return false, domain.ErrRouteStageConflict
	}
	if known := rows[0]; known != nil {
		if !immutableKV(known) || !durableAuthRecord(known, routeStageObservationLimit) || !bytes.Equal(raw, known.Value) {
			return false, domain.ErrRouteStageConflict
		}
		return false, nil
	}
	state, err := s.pinRouteStageObservation(ctx, o.Target, o.OperationID, false)
	if err != nil || !o.Matches(state.proof) {
		return false, domain.ErrRouteStageConflict
	}
	head := s.writer.head
	conditions := append(state.checks.conditions, recordCondition(history, nil), recordCondition(state.key, state.sample))
	if state.sample != nil {
		last, err := readRouteStageObservation(state.sample, state.confirmed, state.proof, head)
		if err != nil || !laterRouteStageEvent(o.ObservedAt, last.Observation.ObservedAt) {
			return false, domain.ErrRouteStageConflict
		}
	}
	if state.conflict != nil {
		last, valid := readRouteStageConflict(state.conflict, state.confirmed, state.proof, head)
		if !valid || !laterRouteStageEvent(o.ObservedAt, last.Observation.ObservedAt) {
			return false, domain.ErrRouteStageConflict
		}
		pin, err := s.pinRouteStageConflictHistory(ctx, key, state.conflict)
		if err != nil {
			return false, err
		}
		conditions = append(conditions, pin)
	}
	if _, fresh := routeStageFreshness(o.ObservedAt, time.Now()); !fresh {
		return false, domain.ErrRouteStageConflict
	}
	written, err := s.txn(ctx).If(conditions...).Then(
		clientv3.OpPut(history, string(raw)), clientv3.OpPut(key, string(raw)), clientv3.OpDelete(state.key)).Commit()
	return err == nil && !written.Succeeded, err
}

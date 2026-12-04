package etcd

import (
	"context"
	"encoding/json"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
	"switchyard/internal/telemetry/pfstage"
)

func routeStageFailureKey(root string, target domain.RouteStageIdentity, fence uint64) string {
	return routeStageGenerationKey(root, target.Scope, fence) + "/failures/" + component(target.StepID)
}

func readRouteStageFailure(row *mvccpb.KeyValue, head WriterHead) (domain.SignedRouteStageReceipt, bool) {
	var proof domain.SignedRouteStageReceipt
	if !durableAuthRecord(row, routeStageRecordLimit) || decode(row.Value, &proof) != nil {
		return proof, false
	}
	permit := proof.Receipt.Permit
	signer, found := head.routedSigner(permit.Target.Scope)
	return proof, found && proof.VerifyFailure(permit, signer) == nil
}

func (s *Store) recordRouteStageFailure(ctx context.Context, signed domain.SignedRouteStageReceipt) (resultErr error) {
	permit := signed.Receipt.Permit
	signer, found := s.writer.head.routedSigner(permit.Target.Scope)
	at, err := time.Parse(time.RFC3339Nano, signed.Receipt.ObservedAt)
	if !found || !activeRouteStageAssignment(s.writer.head, permit.Assignment) || signed.VerifyFailure(permit, signer) != nil ||
		err != nil || at.After(time.Now().Add(5*time.Second)) {
		return domain.ErrRouteStageReceipt
	}
	ctx, finish := pfstage.Begin(ctx, permit, "controller")
	defer func() { finish(resultErr) }()
	pfstage.Observe(ctx, signed.Receipt.ObservedAt)
	assignment, err := s.pinRouteStageAssignment(ctx, permit.Assignment)
	if err != nil {
		return err
	}
	keys := []string{routeStagePermitKey(s.root, permit.Target), routeStageOperationKey(s.root, permit.Target.Scope, permit.OperationID),
		routeStageFailureKey(s.root, permit.Target, permit.Assignment.Fence)}
	view, err := s.txn(ctx).Then(routedDependencyReads(keys)...).Commit()
	if err != nil {
		return err
	}
	rows, err := transactionReads(view.Responses, len(keys))
	if err != nil || !sameDurableAssignment(rows[0], rows[1]) {
		return domain.ErrRouteStageReceipt
	}
	issued, valid := readRouteStageRecord(rows[1], s.writer.head)
	if !valid || !issued.Permit.Equal(permit) {
		return domain.ErrRouteStageReceipt
	}
	if rows[2] != nil {
		previous, valid := readRouteStageFailure(rows[2], s.writer.head)
		old := previous.Receipt.Permit
		if !valid || old.Assignment != permit.Assignment || old.Target != permit.Target {
			return domain.ErrRouteStageReceipt
		}
		if old.AttemptFence >= permit.AttemptFence {
			return nil
		}
	}
	raw, err := json.Marshal(signed)
	if err != nil || len(raw) > routeStageRecordLimit {
		return domain.ErrRouteStageReceipt
	}
	checks := assignment.conditions
	for i, key := range keys {
		checks = append(checks, recordCondition(key, rows[i]))
	}
	// A failure never writes the successful receipt, readiness, or watermark.
	step := pfstage.Step(ctx, pfstage.ReceiptCAS)
	written, err := s.txn(ctx).If(checks...).Then(clientv3.OpPut(keys[2], string(raw))).Commit()
	step()
	if err != nil {
		return err
	}
	if !written.Succeeded {
		return domain.ErrRouteStageReceipt
	}
	return nil
}

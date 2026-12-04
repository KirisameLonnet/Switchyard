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
	if !found || signed.VerifyFailure(permit, signer) != nil ||
		err != nil || at.After(time.Now().Add(5*time.Second)) {
		return domain.ErrRouteStageReceipt
	}
	scopedPF := permit.Target.Platform == "opnsense" && permit.Assignment.PFContinuation != (domain.PFRouteContinuation{})
	if !activeRouteStageAssignment(s.writer.head, permit.Assignment) {
		if scopedPF && s.pfFailureAssignmentSuperseded(ctx, permit.Assignment) {
			return domain.ErrPFActivationFailureSuperseded
		}
		return domain.ErrRouteStageReceipt
	}
	ctx, finish := pfstage.Begin(ctx, permit, "controller")
	defer func() { finish(resultErr) }()
	pfstage.Observe(ctx, signed.Receipt.ObservedAt)
	assignment, err := s.pinRouteStageAssignment(ctx, permit.Assignment)
	if err != nil {
		if scopedPF && s.pfFailureAssignmentSuperseded(ctx, permit.Assignment) {
			return domain.ErrPFActivationFailureSuperseded
		}
		return err
	}
	keys := []string{routeStagePermitKey(s.root, permit.Target), routeStageOperationKey(s.root, permit.Target.Scope, permit.OperationID),
		routeStageFailureKey(s.root, permit.Target, permit.Assignment.Fence)}
	view, err := s.txn(ctx).Then(routedDependencyReads(keys)...).Commit()
	if err != nil {
		return err
	}
	rows, err := transactionReads(view.Responses, len(keys))
	if err != nil {
		return domain.ErrRouteStageReceipt
	}
	issued, valid := readRouteStageRecord(rows[1], s.writer.head)
	if !valid || !issued.Permit.Equal(permit) {
		return domain.ErrRouteStageReceipt
	}
	if !sameDurableAssignment(rows[0], rows[1]) {
		if scopedPF {
			current, valid := readRouteStageRecord(rows[0], s.writer.head)
			p := current.Permit
			if valid && p.Target == permit.Target &&
				(pfFailureAssignmentReplaced(permit.Assignment, p.Assignment) ||
					p.Assignment == permit.Assignment && p.AttemptFence > permit.AttemptFence) {
				return domain.ErrPFActivationFailureSuperseded
			}
		}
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
	if signed.Receipt.FailureCode == domain.OPNsenseActivationInterrupted {
		recovery, err := s.pinPFContinuationRollbackState(ctx, permit.Target.Scope, true)
		if err != nil {
			return err
		}
		if !recovery.interrupted.Equal(permit) || at.Before(recovery.observation.notBefore) {
			return domain.ErrRouteStageReceipt
		}
		checks = append(checks, recovery.observation.checks.conditions...)
		checks, err = compactGuardComparisons(checks)
		if err != nil {
			return err
		}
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

// A transient read failure or an uninitialized scope is not evidence that
// an undelivered failure can be discarded.
func (s *Store) pfFailureAssignmentSuperseded(ctx context.Context, prior domain.RouteStageAssignment) bool {
	view, err := s.txn(ctx).Then(clientv3.OpGet(routeStageAssignmentKey(s.root, prior.Scope))).Commit()
	if err != nil {
		return false
	}
	rows, err := transactionReads(view.Responses, 1)
	if err != nil {
		return false
	}
	current, err := s.readStagedRouteAssignment(rows[0], prior.Scope)
	return err == nil && pfFailureAssignmentReplaced(prior, current.Assignment)
}

func pfFailureAssignmentReplaced(prior, current domain.RouteStageAssignment) bool {
	return prior.Scope == current.Scope && prior.Platform == current.Platform && prior.AuthorityID == current.AuthorityID &&
		(current.AuthorityGeneration > prior.AuthorityGeneration ||
			current.AuthorityGeneration == prior.AuthorityGeneration && current.Epoch == prior.Epoch && current.Fence > prior.Fence)
}

// A claim distinguishes operations that may have reached the native executor
// from untouched permits, which the existing scheduler may still replace.
type pfActivationClaim struct {
	condition clientv3.Cmp
	write     clientv3.Op
	recorded  bool
}

func (s *Store) pinPFActivationClaim(ctx context.Context, permit domain.RouteStagePermit) (pfActivationClaim, error) {
	key := routeStageScopeKey(s.root, permit.Target.Scope) + "/activation-claims/" + component(permit.OperationID)
	var claim pfActivationClaim
	view, err := s.txn(ctx).Then(clientv3.OpGet(key)).Commit()
	if err != nil {
		return claim, err
	}
	rows, err := transactionReads(view.Responses, 1)
	if err != nil {
		return claim, domain.ErrRouteStagePermit
	}
	raw, err := json.Marshal(permit)
	if err != nil {
		return claim, domain.ErrRouteStagePermit
	}
	digest := digestBytes(raw)
	row := rows[0]
	if row != nil && (!immutableKV(row) || string(row.Value) != digest) {
		return claim, domain.ErrRouteStagePermit
	}
	return pfActivationClaim{condition: recordCondition(key, row), recorded: row != nil, write: clientv3.OpPut(key, digest)}, nil
}

func (s *Store) pinPFActivationFailure(ctx context.Context, permit domain.RouteStagePermit) (clientv3.Cmp, error) {
	key := routeStageFailureKey(s.root, permit.Target, permit.Assignment.Fence)
	view, err := s.txn(ctx).Then(clientv3.OpGet(key)).Commit()
	if err != nil {
		return clientv3.Cmp{}, err
	}
	rows, err := transactionReads(view.Responses, 1)
	if err != nil {
		return clientv3.Cmp{}, err
	}
	failure, valid := readRouteStageFailure(rows[0], s.writer.head)
	if !valid || !failure.Receipt.Permit.Equal(permit) {
		return clientv3.Cmp{}, ErrRoutedDependency
	}
	return recordCondition(key, rows[0]), nil
}

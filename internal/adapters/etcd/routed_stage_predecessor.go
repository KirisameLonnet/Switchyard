package etcd

import (
	"context"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

// Assignment alone cannot authorize a native write. Its predecessor is the
// last immutable signed activation, including across abandoned assignments.
// Each executor must still verify that exact local checkpoint and native state.
func (s *Store) pinStageAssignmentPredecessor(ctx context.Context, next *domain.RouteStageAssignment,
	current domain.RouteStageAssignment, watermark *mvccpb.KeyValue,
) ([]clientv3.Cmp, domain.SignedRouteStageReceipt, error) {
	var empty domain.SignedRouteStageReceipt
	proof, valid := readSignedRouteStage(watermark, s.writer.head)
	old := proof.Receipt.Permit
	if !valid || old.Target.Stage != domain.ActivateIngress || old.Assignment.Fence > current.Fence ||
		old.Assignment.Release.Revision > current.Release.Revision {
		return nil, empty, ErrRouteStageAssignment
	}
	next.ExpectedRevision = old.Assignment.Release.Revision
	next.PredecessorDigest = digestBytes(watermark.Value)
	if current != old.Assignment && current.PredecessorDigest != next.PredecessorDigest {
		return nil, empty, ErrRouteStageAssignment
	}
	verified, checks, err := s.pinStagePredecessorHistory(ctx, *next, old.OperationID)
	if err != nil {
		return nil, empty, err
	}
	// The mutable native watermark and its immutable receipt were originally
	// committed together. A copied or rewritten watermark is not that result.
	key := routeStageReceiptKey(s.root, old.Target.Scope, old.OperationID)
	view, err := s.txn(ctx).If(checks...).Then(clientv3.OpGet(key)).Commit()
	if err != nil || !view.Succeeded {
		return nil, empty, ErrRouteStageAssignment
	}
	rows, err := transactionReads(view.Responses, 1)
	if err != nil || !sameDurableAssignment(watermark, rows[0]) {
		return nil, empty, ErrRouteStageAssignment
	}
	return checks, verified, nil
}

func (s *Store) pinStagePredecessorHistory(ctx context.Context, assignment domain.RouteStageAssignment,
	operationID string,
) (domain.SignedRouteStageReceipt, []clientv3.Cmp, error) {
	var empty domain.SignedRouteStageReceipt
	if !sandboxNodeID(operationID) {
		return empty, nil, ErrRouteStageAssignment
	}
	receiptKey := routeStageReceiptKey(s.root, assignment.Scope, operationID)
	view, err := s.txn(ctx).Then(clientv3.OpGet(receiptKey)).Commit()
	if err != nil {
		return empty, nil, err
	}
	rows, err := transactionReads(view.Responses, 1)
	if err != nil || !immutableKV(rows[0]) {
		return empty, nil, ErrRouteStageAssignment
	}
	receipt := rows[0]
	proof, valid := readSignedRouteStage(receipt, s.writer.head)
	p := proof.Receipt.Permit
	signer, found := s.writer.head.routedSigner(assignment.Scope)
	if !valid || !found || p.OperationID != operationID || assignment.VerifyPredecessor(proof, signer) != nil {
		return empty, nil, ErrRouteStageAssignment
	}
	keys := []string{routeStageOperationKey(s.root, assignment.Scope, operationID), routeStageAssignmentHistory(s.root, p.Assignment)}
	checks := []clientv3.Cmp{recordCondition(receiptKey, receipt)}
	view, err = s.txn(ctx).If(checks...).Then(routedDependencyReads(keys)...).Commit()
	if err != nil || !view.Succeeded {
		return empty, nil, ErrRouteStageAssignment
	}
	rows, err = transactionReads(view.Responses, len(keys))
	if err != nil || !immutableKV(rows[0]) || !immutableKV(rows[1]) ||
		receipt.ModRevision <= rows[0].ModRevision || rows[0].ModRevision <= rows[1].ModRevision {
		return empty, nil, ErrRouteStageAssignment
	}
	issued, valid := readRouteStageRecord(rows[0], s.writer.head)
	assigned, err := readStagedRouteAssignment(rows[1], s.writer.head, assignment.Scope)
	if !valid || !issued.Permit.Equal(p) || err != nil || assigned.Assignment != p.Assignment {
		return empty, nil, ErrRouteStageAssignment
	}
	for i, key := range keys {
		checks = append(checks, recordCondition(key, rows[i]))
	}
	return proof, checks, nil
}

func (s *Store) stagePredecessorMatches(assignment domain.RouteStageAssignment, watermark *mvccpb.KeyValue) bool {
	if assignment.PredecessorDigest == "" {
		return watermark == nil
	}
	proof, valid := readSignedRouteStage(watermark, s.writer.head)
	signer, found := s.writer.head.routedSigner(assignment.Scope)
	return valid && found && assignment.VerifyPredecessor(proof, signer) == nil
}

func (s *Store) stageActivationBaseMatches(permit domain.RouteStagePermit, watermark *mvccpb.KeyValue) bool {
	if s.stagePredecessorMatches(permit.Assignment, watermark) {
		return true
	}
	proof, valid := readSignedRouteStage(watermark, s.writer.head)
	installed := proof.Receipt.Permit
	return valid && installed.Target.Stage == domain.ActivateIngress && installed.Assignment == permit.Assignment &&
		(permit.Target.Stage != domain.ActivateIngress || installed.Equal(permit))
}

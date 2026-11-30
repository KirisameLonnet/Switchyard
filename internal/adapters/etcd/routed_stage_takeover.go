package etcd

import (
	"context"
	"encoding/json"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

func stageTakeoverMatchesHead(a domain.RouteStageAssignment, proof *domain.SignedRouteTakeover, head WriterHead, headDigest string) bool {
	if a.TakeoverDigest == "" {
		return proof == nil
	}
	if proof == nil {
		return false
	}
	c := proof.Measurement.Challenge
	signer, found := head.routedSigner(a.Scope)
	return found && c.NextHeadDigest == headDigest && c.IntentRoot == head.IntentRoot && c.IntentClusterID == head.IntentClusterID &&
		a.VerifyTakeoverPredecessor(c.Source.Measurement.Challenge.Activation, *proof, signer) == nil
}

func stageHistoricalHead(head WriterHead, proof domain.SignedRouteTakeover) WriterHead {
	source := proof.Measurement.Challenge.Source.Measurement.Challenge
	head.Epoch, head.Generation, head.IntentClusterID = source.Epoch, source.Generation, source.IntentClusterID
	return head
}

// A controller needs this exact, read-only authority receipt only when it
// creates the first post-takeover assignment. Later claims pin its immutable
// assignment copy, the signed source history, and the same active writer head.
func (s *Store) readTransferredRouteAssignment(ctx context.Context, row *mvccpb.KeyValue, scope domain.NodeRecoveryScope) (stagedRouteAssignment, *domain.SignedRouteTakeover, error) {
	var empty, hint stagedRouteAssignment
	if !durableAuthRecord(row, routeStageRecordLimit) || decode(row.Value, &hint) != nil || !hint.Assignment.Valid() ||
		hint.Assignment.Scope != scope || hint.Assignment.Epoch == s.writer.head.Epoch {
		return empty, nil, ErrRouteStageAssignment
	}
	proof, err := s.transferredRouteProof(ctx, hint.Assignment)
	if err != nil {
		return empty, nil, err
	}
	f, c := s.writer, proof.Measurement.Challenge
	record, err := readStagedRouteAssignmentForHead(row, stageHistoricalHead(f.head, *proof), scope, c.Source.Measurement.Challenge.HeadDigest)
	if err != nil {
		return empty, nil, err
	}
	return record, proof, nil
}

func (s *Store) transferredRouteProof(ctx context.Context, a domain.RouteStageAssignment) (*domain.SignedRouteTakeover, error) {
	if !a.Valid() || a.Epoch == s.writer.head.Epoch {
		return nil, ErrRouteStageAssignment
	}
	f := s.writer
	key := takeoverKey(f.key+"/successors/"+component(a.Epoch)+"/node-takeover/routes/", "receipt", a.Scope)
	view, err := f.client.Txn(ctx).If(clientv3.Compare(clientv3.ModRevision(f.key), "=", f.revision)).Then(clientv3.OpGet(key)).Commit()
	if err != nil || view == nil || !view.Succeeded || view.Header == nil || view.Header.ClusterId != f.clusterID {
		return nil, ErrRouteStageAssignment
	}
	rows, err := transactionReads(view.Responses, 1)
	var proof domain.SignedRouteTakeover
	signer, found := f.head.routedSigner(a.Scope)
	if err != nil || !found || !durableAuthRecord(rows[0], routeStageRecordLimit) || !immutableKV(rows[0]) ||
		rows[0].ModRevision >= f.revision || decode(rows[0].Value, &proof) != nil || proof.Verify(proof.Measurement.Challenge, signer) != nil {
		return nil, ErrRouteStageAssignment
	}
	c := proof.Measurement.Challenge
	if c.NextHeadDigest != f.digest || c.NextEpoch != f.epoch || c.NextGeneration != f.head.Generation || c.AuthorityID != f.head.AuthorityID ||
		c.IntentClusterID != f.head.IntentClusterID || c.IntentRoot != s.root || a != c.Source.Measurement.Challenge.Activation.Receipt.Permit.Assignment {
		return nil, ErrRouteStageAssignment
	}
	return &proof, nil
}

func (s *Store) stageAssignmentTakeover(ctx context.Context, a domain.RouteStageAssignment) (*domain.SignedRouteTakeover, error) {
	if a.TakeoverDigest == "" {
		return nil, nil
	}
	view, err := s.txn(ctx).Then(clientv3.OpGet(routeStageAssignmentKey(s.root, a.Scope))).Commit()
	if err != nil {
		return nil, ErrRouteStageAssignment
	}
	rows, err := transactionReads(view.Responses, 1)
	if err != nil {
		return nil, ErrRouteStageAssignment
	}
	record, err := readStagedRouteAssignment(rows[0], s.writer.head, a.Scope)
	if err != nil || record.Assignment != a || record.Takeover == nil {
		return nil, ErrRouteStageAssignment
	}
	return record.Takeover, nil
}

func verifyStagePredecessor(a domain.RouteStageAssignment, previous domain.SignedRouteStageReceipt, proof *domain.SignedRouteTakeover, signer domain.NodeRecoverySigner) error {
	if proof != nil {
		return a.VerifyTakeoverPredecessor(previous, *proof, signer)
	}
	return a.VerifyPredecessor(previous, signer)
}

func (s *Store) readPreviousRouteStage(ctx context.Context, a domain.RouteStageAssignment, row *mvccpb.KeyValue) (routeStageRecord, bool) {
	if current, valid := readRouteStageRecord(row, s.writer.head); valid {
		return current, true
	}
	proof, err := s.stageAssignmentTakeover(ctx, a)
	if err != nil || proof == nil {
		return routeStageRecord{}, false
	}
	old, valid := readRouteStageRecord(row, stageHistoricalHead(s.writer.head, *proof))
	return old, valid && old.Permit.Assignment == proof.Measurement.Challenge.Source.Measurement.Challenge.Activation.Receipt.Permit.Assignment
}

func (s *Store) newerRouteStage(ctx context.Context, a domain.RouteStageAssignment, target domain.RouteStageIdentity, old domain.RouteStagePermit) bool {
	if newerRouteStageAssignment(a, target, old) {
		return true
	}
	proof, err := s.stageAssignmentTakeover(ctx, a)
	if err != nil || proof == nil {
		return false
	}
	source := proof.Measurement.Challenge.Source.Measurement.Challenge.Activation
	signer, found := s.writer.head.routedSigner(a.Scope)
	return found && a.VerifyTakeoverPredecessor(source, *proof, signer) == nil && old.Valid() && old.Assignment == source.Receipt.Permit.Assignment &&
		target.Scope == old.Target.Scope && target.Platform == old.Target.Platform && target.Stage == old.Target.Stage && target.StepID == old.Target.StepID
}

func headDigest(head WriterHead) string {
	raw, _ := json.Marshal(head)
	return digestBytes(raw)
}

func takeoverForAssignment(a domain.RouteStageAssignment, proof *domain.SignedRouteTakeover) *domain.SignedRouteTakeover {
	if a.TakeoverDigest == "" {
		return nil
	}
	return proof
}

// Historical confirmation is visible only when it is the exact signed source
// of the independently active handoff. It grants no old execution readiness.
func (s *Store) readWorkRouteStage(ctx context.Context, row *mvccpb.KeyValue) (domain.SignedRouteStageReceipt, bool) {
	if signed, valid := readSignedRouteStage(row, s.writer.head); valid {
		return signed, true
	}
	var supplied domain.SignedRouteStageReceipt
	if !durableAuthRecord(row, routeStageRecordLimit) || decode(row.Value, &supplied) != nil {
		return supplied, false
	}
	proof, err := s.transferredRouteProof(ctx, supplied.Receipt.Permit.Assignment)
	if err != nil {
		return supplied, false
	}
	source := proof.Measurement.Challenge.Source.Measurement.Challenge.Activation
	digest, err := source.Digest()
	return source, err == nil && digestBytes(row.Value) == digest
}

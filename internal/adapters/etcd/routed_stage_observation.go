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

const routeStageObservationLimit = 8 << 10

func routeStageObservationKey(root string, target domain.RouteStageIdentity) string {
	return routeStageScopeKey(root, target.Scope) + "/observations/" + component(target.StepID)
}

func readRouteStageObservation(row, confirmed *mvccpb.KeyValue, proof domain.SignedRouteStageReceipt,
	head WriterHead,
) (domain.SignedRouteStageObservation, error) {
	var sample domain.SignedRouteStageObservation
	signer, found := head.routedSigner(proof.Receipt.Permit.Target.Scope)
	if !found || !durableAuthRecord(row, routeStageObservationLimit) || row.CreateRevision <= confirmed.ModRevision ||
		decode(row.Value, &sample) != nil || sample.Verify(signer) != nil || !sample.Observation.Matches(proof) {
		return domain.SignedRouteStageObservation{}, domain.ErrRouteStageObservation
	}
	return sample, nil
}

type pinnedRouteStageObservation struct {
	artifact  []byte
	proof     domain.SignedRouteStageReceipt
	key       string
	confirmed *mvccpb.KeyValue
	sample    *mvccpb.KeyValue
	checks    routedDependencyChecks
}

// ClaimRouteStageObservation returns read-only measurement inputs for an
// already confirmed attempt, including after its installation permit expires.
func (s *Store) ClaimRouteStageObservation(ctx context.Context, proof domain.SignedRouteStageReceipt) ([]byte, error) {
	p := proof.Receipt.Permit
	raw, err := json.Marshal(proof)
	if err != nil || len(raw) > routeStageRecordLimit || !p.Valid() {
		return nil, domain.ErrRouteStageObservation
	}
	state, err := s.pinRouteStageObservation(ctx, p.Target, p.OperationID)
	if err != nil || !bytes.Equal(raw, state.confirmed.Value) || !state.checks.fresh() {
		return nil, domain.ErrRouteStageObservation
	}
	verified, err := s.txn(ctx).If(state.checks.conditions...).Then(clientv3.OpGet(state.key)).Commit()
	if err != nil || !verified.Succeeded || !state.checks.fresh() {
		return nil, domain.ErrRouteStageObservation
	}
	return state.artifact, nil
}

// RecordRouteStageObservation updates a separate freshness sample. The
// immutable receipt, dependency pin and Work watermarks retain their identity.
func (s *Store) RecordRouteStageObservation(ctx context.Context, signed domain.SignedRouteStageObservation) error {
	o := signed.Observation
	if s == nil || s.writer == nil || ctx == nil {
		return domain.ErrRouteStageObservation
	}
	head := s.writer.head
	signer, found := head.routedSigner(o.Target.Scope)
	if !found || signed.Verify(signer) != nil {
		return domain.ErrRouteStageObservation
	}
	raw, err := json.Marshal(signed)
	if err != nil || len(raw) > routeStageObservationLimit {
		return domain.ErrRouteStageObservation
	}
	state, err := s.pinRouteStageObservation(ctx, o.Target, o.OperationID)
	if err != nil || !o.Matches(state.proof) {
		return domain.ErrRouteStageObservation
	}
	condition := recordCondition(state.key, state.sample)
	write := clientv3.OpPut(state.key, string(raw))
	if state.sample != nil {
		previous, err := readRouteStageObservation(state.sample, state.confirmed, state.proof, head)
		if err != nil {
			return err
		}
		old, _ := time.Parse(time.RFC3339Nano, previous.Observation.ObservedAt)
		current, _ := time.Parse(time.RFC3339Nano, o.ObservedAt)
		if bytes.Equal(raw, state.sample.Value) {
			write = clientv3.OpGet(state.key)
		} else if !current.After(old) {
			return domain.ErrRouteStageObservation
		}
	}
	if _, fresh := routeStageFreshness(o.ObservedAt, time.Now()); !fresh || !state.checks.fresh() {
		return domain.ErrRouteStageObservation
	}
	written, err := s.txn(ctx).If(append(state.checks.conditions, condition)...).Then(write).Commit()
	if err != nil || !written.Succeeded {
		return domain.ErrRouteStageObservation
	}
	return nil
}

func (s *Store) pinRouteStageObservation(ctx context.Context, target domain.RouteStageIdentity, operationID string) (pinnedRouteStageObservation, error) {
	var empty pinnedRouteStageObservation
	if s == nil || s.writer == nil || ctx == nil || !target.Valid() || !sandboxNodeID(operationID) {
		return empty, domain.ErrRouteStageObservation
	}
	ready := routeStageReadyKey(s.root, target)
	receipt := routeStageReceiptKey(s.root, target.Scope, operationID)
	current := routeStagePermitKey(s.root, target)
	operation := routeStageOperationKey(s.root, target.Scope, operationID)
	key := routeStageObservationKey(s.root, target)
	names := []string{ready, receipt, current, operation, key}
	view, err := s.txn(ctx).Then(routedDependencyReads(names)...).Commit()
	if err != nil {
		return empty, err
	}
	rows, err := transactionReads(view.Responses, len(names))
	if err != nil || !sameDurableAssignment(rows[0], rows[1]) || !sameDurableAssignment(rows[2], rows[3]) ||
		rows[1].ModRevision <= rows[3].ModRevision {
		return empty, domain.ErrRouteStageObservation
	}
	proof, valid := readSignedRouteStage(rows[1], s.writer.head)
	issued, known := readRouteStageRecord(rows[3], s.writer.head)
	p := proof.Receipt.Permit
	if !valid || !known || p.Target != target || p.OperationID != operationID || !issued.Permit.Equal(p) {
		return empty, domain.ErrRouteStageObservation
	}
	at, _ := time.Parse(time.RFC3339Nano, proof.Receipt.ObservedAt)
	base, checks, err := s.pinRouteStageExecution(ctx, issued, at)
	if err != nil {
		return empty, err
	}
	for i, name := range names[:len(names)-1] {
		checks.conditions = append(checks.conditions, recordCondition(name, rows[i]))
	}
	return pinnedRouteStageObservation{artifact: base.Projection, proof: proof, key: key,
		confirmed: rows[1], sample: rows[4], checks: checks}, nil
}

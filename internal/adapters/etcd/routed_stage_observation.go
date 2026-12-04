package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

const routeStageObservationLimit = 8 << 10

func routeStageObservationKey(root string, target domain.RouteStageIdentity, fence uint64) string {
	return routeStageGenerationKey(root, target.Scope, fence) + "/observations/" + component(target.StepID)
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
	artifact    []byte
	proof       domain.SignedRouteStageReceipt
	key         string
	confirmed   *mvccpb.KeyValue
	sample      *mvccpb.KeyValue
	conflictKey string
	conflict    *mvccpb.KeyValue
	checks      routedDependencyChecks
	notBefore   time.Time
}

// ClaimRouteStageObservation returns read-only measurement inputs for an
// already confirmed attempt, including after its installation permit expires.
func (s *Store) ClaimRouteStageObservation(ctx context.Context, proof domain.SignedRouteStageReceipt) ([]byte, error) {
	p := proof.Receipt.Permit
	raw, err := json.Marshal(proof)
	if err != nil || len(raw) > routeStageRecordLimit || !p.Valid() {
		return nil, domain.ErrRouteStageObservation
	}
	// A recorded activation can measure local drift while its dependencies
	// are unavailable. Publishing fresh readiness still checks those dependencies.
	state, err := s.pinClaimedRouteStageObservation(ctx, p.Target, p.OperationID, p.Target.Stage != domain.ActivateIngress)
	if err != nil || !bytes.Equal(raw, state.confirmed.Value) || !state.checks.fresh() {
		return nil, domain.ErrRouteStageObservation
	}
	conditions, err := compactGuardComparisons(state.checks.conditions)
	if err != nil {
		return nil, domain.ErrRouteStageObservation
	}
	verified, err := s.txn(ctx).If(conditions...).Then(clientv3.OpGet(state.key)).Commit()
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
	state, err := s.pinClaimedRouteStageObservation(ctx, o.Target, o.OperationID, true)
	if err != nil || !o.Matches(state.proof) {
		return domain.ErrRouteStageObservation
	}
	if !state.notBefore.IsZero() {
		at, err := time.Parse(time.RFC3339Nano, o.ObservedAt)
		if err != nil || at.Before(state.notBefore) {
			return domain.ErrRouteStageObservation
		}
	}
	condition := recordCondition(state.key, state.sample)
	write := clientv3.OpPut(state.key, string(raw))
	alreadyRecorded := false
	if state.sample != nil {
		previous, err := readRouteStageObservation(state.sample, state.confirmed, state.proof, head)
		if err != nil {
			return err
		}
		old, _ := time.Parse(time.RFC3339Nano, previous.Observation.ObservedAt)
		current, _ := time.Parse(time.RFC3339Nano, o.ObservedAt)
		if bytes.Equal(raw, state.sample.Value) {
			write = clientv3.OpGet(state.key)
			alreadyRecorded = true
		} else if !current.After(old) {
			return domain.ErrRouteStageObservation
		}
	}
	if _, fresh := routeStageFreshness(o.ObservedAt, time.Now()); !fresh || !state.checks.fresh() {
		return domain.ErrRouteStageObservation
	}
	conditions := append(state.checks.conditions, condition)
	if o.Target.SupportsRouteGuard() && o.Target.Stage == domain.ActivateIngress {
		key := routeStageGuardChangeKey(s.root, o.Target, state.proof.Receipt.Permit.Assignment.Fence)
		view, err := s.txn(ctx).Then(clientv3.OpGet(key)).Commit()
		if err != nil {
			return err
		}
		rows, err := transactionReads(view.Responses, 1)
		if err != nil {
			return domain.ErrRouteStageObservation
		}
		if rows[0] == nil {
			if o.GuardChangeFence != 0 {
				return domain.ErrRouteStageObservation
			}
		} else {
			change, history, err := s.pinGuardChangeHistory(ctx, state.proof, rows[0])
			if err != nil || change.Action != "resume" ||
				o.GuardChangeFence != change.Fence || o.NativeGuardDigest == "" {
				return domain.ErrRouteStageObservation
			}
			conditions = append(conditions, history)
		}
		conditions = append(conditions, recordCondition(key, rows[0]))
	} else if o.GuardChangeFence != 0 {
		return domain.ErrRouteStageObservation
	}
	writes := []clientv3.Op{write}
	if state.conflict != nil {
		current, valid := readRouteStageConflict(state.conflict, state.confirmed, state.proof, head)
		if !valid || !laterRouteStageEvent(o.ObservedAt, current.Observation.ObservedAt) {
			return domain.ErrRouteStageObservation
		}
		history, err := s.pinRouteStageConflictHistory(ctx, state.conflictKey, state.conflict)
		if err != nil {
			return domain.ErrRouteStageObservation
		}
		conditions = append(conditions, history)
		writes = append(writes, clientv3.OpDelete(state.conflictKey))
	}
	conditions, err = compactGuardComparisons(conditions)
	if err != nil {
		return domain.ErrRouteStageObservation
	}
	start := time.Now()
	written, err := s.txn(ctx).If(conditions...).Then(writes...).Commit()
	if err != nil || !written.Succeeded {
		return domain.ErrRouteStageObservation
	}
	if !alreadyRecorded {
		permit := state.proof.Receipt.Permit
		slog.DebugContext(ctx, "route stage observation committed", "work", permit.Assignment.Release.WorkID,
			"platform", permit.Target.Platform, "stage", permit.Target.Stage, "observed_at", o.ObservedAt,
			"revision", written.Header.Revision, "cas_started_at", start.UTC(), "cas_finished_at", time.Now().UTC())
	}
	return nil
}

func (s *Store) pinRouteStageObservation(ctx context.Context, target domain.RouteStageIdentity,
	operationID string, requireDependencies bool,
) (pinnedRouteStageObservation, error) {
	var empty pinnedRouteStageObservation
	if s == nil || s.writer == nil || ctx == nil || !target.Valid() || !sandboxNodeID(operationID) {
		return empty, domain.ErrRouteStageObservation
	}
	knownOperation, err := s.readRouteStageOperation(ctx, target, operationID)
	if err != nil {
		return empty, err
	}
	fence := knownOperation.Permit.Assignment.Fence
	ready := routeStageReadyKey(s.root, target, fence)
	receipt := routeStageReceiptKey(s.root, target.Scope, operationID)
	current := routeStagePermitKey(s.root, target)
	operation := routeStageOperationKey(s.root, target.Scope, operationID)
	key := routeStageObservationKey(s.root, target, fence)
	const sampleRow = 4
	names := []string{ready, receipt, current, operation, key}
	var conflictKey string
	if target.Stage == domain.ActivateIngress {
		conflictKey = routeStageConflictKey(s.root, target, fence)
		names = append(names, routeStageConfirmedKey(s.root, target.Scope), conflictKey)
	}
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
	var base stagedRouteAssignment
	var checks routedDependencyChecks
	if requireDependencies {
		base, checks, err = s.pinRouteStageExecution(ctx, issued, at)
		if err != nil && target.Platform == "openwrt" && (target.Stage == domain.ActivateIngress || target.Stage == domain.PrepareReturn) {
			base, checks, err = s.pinPFContinuationPeerObservation(ctx, issued, rows[0], at)
		}
	} else {
		base, _, checks, err = s.pinRouteStageContext(ctx, issued, at, false)
	}
	if err != nil {
		return empty, err
	}
	result := pinnedRouteStageObservation{artifact: base.Projection, proof: proof, key: key,
		confirmed: rows[1], sample: rows[sampleRow], conflictKey: conflictKey, checks: checks}
	if conflictKey != "" {
		watermark, conflict := rows[sampleRow+1], rows[sampleRow+2]
		if !sameDurableAssignment(watermark, result.confirmed) || conflict != nil && result.sample != nil {
			return empty, domain.ErrRouteStageObservation
		}
		result.conflict = conflict
	}
	for i, name := range names {
		if i != sampleRow {
			result.checks.conditions = append(result.checks.conditions, recordCondition(name, rows[i]))
		}
	}
	return result, nil
}

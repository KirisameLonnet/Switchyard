package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strconv"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

// Egress switch records are evidence about a node's authorized local choice.
// They never write intent: this store only appends observations under the
// node's own namespace and reads them for the console and the drift check.

func egressSwitchObservationKey(root string, scope domain.NodeRecoveryScope, planHash, group string) string {
	return root + "/tenants/" + component(scope.TenantID) + "/nodes/" + component(scope.NodeID) +
		"/namespaces/" + component(scope.NamespaceID) + "/egress-switch/" + component(planHash) + "/" + component(group)
}

func egressSwitchAlertKey(root string, scope domain.NodeRecoveryScope, planHash, group string) string {
	return egressSwitchObservationKey(root, scope, planHash, group) + "/alerts"
}

func egressSwitchConflictKey(root string, scope domain.NodeRecoveryScope, planHash, group string) string {
	return egressSwitchObservationKey(root, scope, planHash, group) + "/conflict"
}

// RecordEgressSwitchObservation stores one authorized local switch. The
// sequence must advance past the previous observation; a replay is accepted
// only when it is byte-identical to the stored record.
func (s *Store) RecordEgressSwitchObservation(ctx context.Context, signed domain.SignedEgressSwitchObservation) error {
	if s == nil || s.writer == nil || ctx == nil {
		return ErrWriterClosed
	}
	o := signed.Observation
	signer, found := s.writer.head.routedSigner(domain.NodeRecoveryScope{TenantID: o.TenantID, NodeID: o.NodeID, NamespaceID: o.NamespaceID})
	if !found || signed.Verify(signer) != nil {
		return domain.ErrEgressSwitch
	}
	raw, err := json.Marshal(signed)
	if err != nil || len(raw) > maxRoutedReceipt {
		return domain.ErrEgressSwitch
	}
	key := egressSwitchObservationKey(s.root, signer.Scope, o.PlanHash, o.GroupID)
	var previous domain.SignedEgressSwitchObservation
	record, found, err := s.readEgressSwitchRecord(ctx, key, &previous)
	if err != nil {
		return err
	}
	if found {
		if bytes.Equal(record.Value, raw) {
			return nil
		}
		if !s.egressSwitchSequenceAfter(o, previous.Observation) {
			return domain.ErrEgressSwitch
		}
	}
	committed, err := s.txn(ctx).If(recordCondition(key, record)).Then(clientv3.OpPut(key, string(raw))).Commit()
	if err != nil {
		return err
	}
	if !committed.Succeeded {
		return domain.ErrEgressSwitch
	}
	return nil
}

// RecordEgressSwitchAlert appends one alert. Alerts are keyed by sequence so a
// repeated delivery is idempotent and never rewrites earlier evidence.
func (s *Store) RecordEgressSwitchAlert(ctx context.Context, signed domain.SignedEgressSwitchAlert) error {
	if s == nil || s.writer == nil || ctx == nil {
		return ErrWriterClosed
	}
	a := signed.Alert
	signer, found := s.writer.head.routedSigner(domain.NodeRecoveryScope{TenantID: a.TenantID, NodeID: a.NodeID, NamespaceID: a.NamespaceID})
	if !found || signed.Verify(signer) != nil {
		return domain.ErrEgressSwitch
	}
	raw, err := json.Marshal(signed)
	if err != nil || len(raw) > maxRoutedReceipt {
		return domain.ErrEgressSwitch
	}
	key := egressSwitchAlertKey(s.root, signer.Scope, a.PlanHash, a.GroupID) + "/" + strconv.FormatUint(a.Sequence, 10)
	var previous domain.SignedEgressSwitchAlert
	record, found, err := s.readEgressSwitchRecord(ctx, key, &previous)
	if err != nil {
		return err
	}
	if found && bytes.Equal(record.Value, raw) {
		return nil
	}
	if found {
		return domain.ErrEgressSwitch
	}
	committed, err := s.txn(ctx).If(recordCondition(key, record)).Then(clientv3.OpPut(key, string(raw))).Commit()
	if err != nil {
		return err
	}
	if !committed.Succeeded {
		return domain.ErrEgressSwitch
	}
	return nil
}

// canonicalEgressSwitchRecord decodes and re-encodes a record, refusing anything
// that is not byte-identical after the round trip.
func canonicalEgressSwitchRecord(raw []byte, out any) bool {
	if len(raw) == 0 || len(raw) > maxRoutedReceipt || json.Unmarshal(raw, out) != nil {
		return false
	}
	canonical, err := json.Marshal(out)
	return err == nil && bytes.Equal(canonical, raw)
}

func (s *Store) readEgressSwitchRecord(ctx context.Context, key string, out any) (*mvccpb.KeyValue, bool, error) {
	reply, err := s.txn(ctx).Then(clientv3.OpGet(key)).Commit()
	if err != nil {
		return nil, false, err
	}
	rows, err := transactionReads(reply.Responses, 1)
	if err != nil {
		return nil, false, domain.ErrEgressSwitch
	}
	row := rows[0]
	if row == nil {
		return nil, false, nil
	}
	if !durableAuthRecord(row, maxRoutedReceipt) {
		return nil, false, domain.ErrEgressSwitch
	}
	// Switch evidence carries probe timestamps as RFC 3339 strings inside
	// time.Time fields, so the strict shape decoder used for intent records
	// would reject it. Require a canonical round-trip instead: no unknown,
	// duplicate or non-canonical field survives it.
	if !canonicalEgressSwitchRecord(row.Value, out) {
		return nil, false, domain.ErrEgressSwitch
	}
	return row, true, nil
}

// egressSwitchSequenceAfter enforces the node's monotonically increasing
// sequence and the same plan/group, so a compromised or confused node cannot
// overwrite an authorized decision with an older one.
func (s *Store) egressSwitchSequenceAfter(next, previous domain.EgressSwitchObservation) bool {
	return next.PlanHash == previous.PlanHash && next.GroupID == previous.GroupID &&
		next.Sequence > previous.Sequence && next.Time().After(previous.Time()) &&
		next.FromPosition == previous.ToPosition && !reflect.DeepEqual(next, previous)
}

// EgressSwitchRecords returns the latest authorized observation plus alerts for
// one group. The caller uses it for the console and for the drift comparison.
func (s *Store) EgressSwitchRecords(ctx context.Context, scope domain.NodeRecoveryScope, planHash, group string) (domain.SignedEgressSwitchObservation, []domain.SignedEgressSwitchAlert, error) {
	var observation domain.SignedEgressSwitchObservation
	var alerts []domain.SignedEgressSwitchAlert
	if s == nil || s.writer == nil || ctx == nil || len(planHash) != 64 || len(group) != 16 {
		return observation, nil, domain.ErrEgressSwitch
	}
	if _, found := s.writer.head.routedSigner(scope); !found {
		return observation, nil, domain.ErrEgressSwitch
	}
	key := egressSwitchObservationKey(s.root, scope, planHash, group)
	reply, err := s.txn(ctx).Then(clientv3.OpGet(key), clientv3.OpGet(egressSwitchAlertKey(s.root, scope, planHash, group)+"/",
		clientv3.WithPrefix(), clientv3.WithLimit(256))).Commit()
	if err != nil {
		return observation, nil, err
	}
	rows, err := transactionReads(reply.Responses[:1], 1)
	if err != nil {
		return observation, nil, domain.ErrEgressSwitch
	}
	if rows[0] == nil {
		return observation, nil, nil
	}
	signer, _ := s.writer.head.routedSigner(scope)
	if !canonicalEgressSwitchRecord(rows[0].Value, &observation) || observation.Verify(signer) != nil {
		return domain.SignedEgressSwitchObservation{}, nil, domain.ErrEgressSwitch
	}
	for _, row := range reply.Responses[1].GetResponseRange().Kvs {
		var alert domain.SignedEgressSwitchAlert
		if !canonicalEgressSwitchRecord(row.Value, &alert) || alert.Verify(signer) != nil {
			return domain.SignedEgressSwitchObservation{}, nil, domain.ErrEgressSwitch
		}
		alerts = append(alerts, alert)
	}
	return observation, alerts, nil
}

// RecordEgressSwitchConflict stores an unauthorized selector change. It is kept
// apart from authorized observations and never modifies intent: drift is
// reported, not adopted.
func (s *Store) RecordEgressSwitchConflict(ctx context.Context, signed domain.SignedEgressSwitchConflict) error {
	if s == nil || s.writer == nil || ctx == nil {
		return ErrWriterClosed
	}
	conflict := signed.Conflict
	scope := domain.NodeRecoveryScope{TenantID: conflict.TenantID, NodeID: conflict.NodeID, NamespaceID: conflict.NamespaceID}
	signer, found := s.writer.head.routedSigner(scope)
	if !found || signed.Verify(signer) != nil {
		return domain.ErrEgressSwitch
	}
	raw, err := json.Marshal(signed)
	if err != nil || len(raw) > maxRoutedReceipt {
		return domain.ErrEgressSwitch
	}
	key := egressSwitchConflictKey(s.root, scope, conflict.PlanHash, conflict.GroupID) + "/" + digestBytes(raw)
	var previous domain.SignedEgressSwitchConflict
	record, found, err := s.readEgressSwitchRecord(ctx, key, &previous)
	if err != nil {
		return err
	}
	if found {
		if bytes.Equal(record.Value, raw) {
			return nil
		}
		return domain.ErrEgressSwitch
	}
	committed, err := s.txn(ctx).If(recordCondition(key, record)).Then(clientv3.OpPut(key, string(raw))).Commit()
	if err != nil {
		return err
	}
	if !committed.Succeeded {
		return domain.ErrEgressSwitch
	}
	return nil
}

// EgressSwitchConflicts returns every recorded external conflict for one group
// of a plan.
func (s *Store) EgressSwitchConflicts(ctx context.Context, scope domain.NodeRecoveryScope, planHash, group string) ([]domain.SignedEgressSwitchConflict, error) {
	if s == nil || s.writer == nil || ctx == nil || len(planHash) != 64 || len(group) != 16 {
		return nil, domain.ErrEgressSwitch
	}
	key := egressSwitchConflictKey(s.root, scope, planHash, group) + "/"
	reply, err := s.txn(ctx).Then(clientv3.OpGet(key, clientv3.WithPrefix(), clientv3.WithLimit(256))).Commit()
	if err != nil {
		return nil, err
	}
	var conflicts []domain.SignedEgressSwitchConflict
	signer, _ := s.writer.head.routedSigner(scope)
	for _, row := range reply.Responses[0].GetResponseRange().Kvs {
		var conflict domain.SignedEgressSwitchConflict
		if !canonicalEgressSwitchRecord(row.Value, &conflict) || conflict.Verify(signer) != nil {
			return nil, domain.ErrEgressSwitch
		}
		conflicts = append(conflicts, conflict)
	}
	return conflicts, nil
}

package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

func opnsenseConflictKey(root string, scope domain.NodeRecoveryScope, epoch string) string {
	current, _ := opnsenseAssignmentKeys(root, scope, "")
	return strings.TrimSuffix(current, "/opnsense-current") + "/opnsense-conflict/" + component(epoch)
}

func opnsenseConflictHistoryKey(conflict string, raw []byte) string {
	return conflict + "/history/" + digestBytes(raw)
}

func decodeOPNsenseConflict(row *mvccpb.KeyValue, head WriterHead, scope domain.NodeRecoveryScope) (domain.SignedOPNsenseConflict, bool) {
	var value domain.SignedOPNsenseConflict
	if !durableAuthRecord(row, maxRoutedReceipt) || json.Unmarshal(row.Value, &value) != nil || !validOPNsenseConflict(value, head, scope) {
		return value, false
	}
	raw, err := json.Marshal(value)
	return value, err == nil && bytes.Equal(raw, row.Value)
}

func validOPNsenseConflict(value domain.SignedOPNsenseConflict, head WriterHead, scope domain.NodeRecoveryScope) bool {
	p := value.Observation.Permit
	_, valid := opnsensePermitExpiry(p)
	signer, found := head.routedSigner(scope)
	return valid && found && activeOPNsensePermitScope(p, head) && value.Verify(head.AuthorityID, signer) == nil
}

func (s *Store) opnsenseConflictHistory(ctx context.Context, key string, row *mvccpb.KeyValue) (clientv3.Cmp, error) {
	history := opnsenseConflictHistoryKey(key, row.Value)
	response, err := s.txn(ctx).If(recordCondition(key, row)).Then(clientv3.OpGet(history)).Commit()
	if err != nil {
		return clientv3.Cmp{}, err
	}
	rows, err := transactionReads(response.Responses, 1)
	if !response.Succeeded || err != nil || !sameDurableAssignment(row, rows[0]) {
		return clientv3.Cmp{}, domain.ErrOPNsenseConflict
	}
	return recordCondition(history, rows[0]), nil
}

// RecordOPNsenseConflict withdraws precisely the associated native readiness.
// The signed installation history and active permit remain available to the node.
func (s *Store) RecordOPNsenseConflict(ctx context.Context, value domain.SignedOPNsenseConflict) error {
	if s == nil || s.writer == nil || ctx == nil {
		return ErrWriterClosed
	}
	o := value.Observation
	if !validOPNsenseConflict(value, s.writer.head, o.Permit.NodeRecoveryScope) {
		return domain.ErrOPNsenseConflict
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > maxRoutedReceipt {
		return domain.ErrOPNsenseConflict
	}
	for range 2 {
		retry, err := s.recordOPNsenseConflict(ctx, o, raw)
		if !retry {
			return err
		}
	}
	return domain.ErrOPNsenseConflict
}

func (s *Store) recordOPNsenseConflict(ctx context.Context, o domain.OPNsenseConflict, raw []byte) (bool, error) {
	p, head := o.Permit, s.writer.head
	scope := p.NodeRecoveryScope
	conflict := opnsenseConflictKey(s.root, scope, p.AuthorityEpoch)
	history := opnsenseConflictHistoryKey(conflict, raw)
	known, err := s.txn(ctx).Then(clientv3.OpGet(history)).Commit()
	if err != nil {
		return false, err
	}
	rows, err := transactionReads(known.Responses, 1)
	if err != nil {
		return false, domain.ErrOPNsenseConflict
	}
	if row := rows[0]; row != nil {
		if !immutableKV(row) || !durableAuthRecord(row, maxRoutedReceipt) || !bytes.Equal(row.Value, raw) {
			return false, domain.ErrOPNsenseConflict
		}
		return false, nil
	}
	state, err := s.readOPNsenseObservationState(ctx, p)
	if err != nil {
		if errors.Is(err, ErrOPNsensePermit) || errors.Is(err, domain.ErrOPNsenseReceipt) {
			return false, domain.ErrOPNsenseConflict
		}
		return false, err
	}
	if o.ReceiptDigest != state.receiptDigest || !o.FreshAt(time.Now()) || state.conflict != nil && state.ready != nil {
		return false, domain.ErrOPNsenseConflict
	}
	if state.ready != nil {
		previous, valid := decodeOPNsenseReadiness(state.ready, head, scope)
		if !valid || previous.Observation.Permit.NodeFence > p.NodeFence || !o.Time().After(previous.Observation.Time()) {
			return false, domain.ErrOPNsenseConflict
		}
	}
	if state.conflict != nil {
		previous, valid := decodeOPNsenseConflict(state.conflict, head, scope)
		if !valid || previous.Observation.Permit.NodeFence > p.NodeFence || !o.Time().After(previous.Observation.Time()) {
			return false, domain.ErrOPNsenseConflict
		}
		condition, err := s.opnsenseConflictHistory(ctx, state.conflictKey, state.conflict)
		if err != nil {
			return false, err
		}
		state.conditions = append(state.conditions, condition)
	}
	conditions := append(state.conditions, recordCondition(history, nil))
	if !o.FreshAt(time.Now()) {
		return false, domain.ErrOPNsenseConflict
	}
	saved, err := s.txn(ctx).If(conditions...).Then(clientv3.OpPut(history, string(raw)),
		clientv3.OpPut(conflict, string(raw)), clientv3.OpDelete(state.readyKey)).Commit()
	return err == nil && !saved.Succeeded, err
}

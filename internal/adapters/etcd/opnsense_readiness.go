package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

func opnsenseReadinessKey(root string, scope domain.NodeRecoveryScope, epoch string) string {
	key, _ := opnsenseAssignmentKeys(root, scope, "")
	return strings.TrimSuffix(key, "/opnsense-current") + "/opnsense-ready/" + component(epoch)
}

func decodeOPNsenseReadiness(row *mvccpb.KeyValue, head WriterHead, scope domain.NodeRecoveryScope) (domain.SignedOPNsenseReadiness, bool) {
	var value domain.SignedOPNsenseReadiness
	signer, found := head.routedSigner(scope)
	if !found || !durableAuthRecord(row, maxRoutedReceipt) || json.Unmarshal(row.Value, &value) != nil ||
		value.Verify(head.AuthorityID, signer) != nil {
		return value, false
	}
	p := value.Observation.Permit
	_, valid := opnsensePermitExpiry(p)
	canonical, err := json.Marshal(value)
	return value, valid && activeOPNsensePermitScope(p, head) && err == nil && bytes.Equal(canonical, row.Value)
}

// RecordOPNsenseReadiness stores a fresh native observation of the exact
// confirmed assignment. Replaying an accepted proof preserves its timestamp.
func (s *Store) RecordOPNsenseReadiness(ctx context.Context, value domain.SignedOPNsenseReadiness) error {
	if s == nil || s.writer == nil || ctx == nil {
		return ErrWriterClosed
	}
	o := value.Observation
	p := o.Permit
	scope := p.NodeRecoveryScope
	head := s.writer.head
	signer, found := head.routedSigner(scope)
	if _, valid := opnsensePermitExpiry(p); !valid || !found || !activeOPNsensePermitScope(p, head) ||
		!o.FreshAt(time.Now()) || value.Verify(head.AuthorityID, signer) != nil {
		return domain.ErrOPNsenseReadiness
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > maxRoutedReceipt {
		return domain.ErrOPNsenseReadiness
	}
	state, err := s.readOPNsenseObservationState(ctx, p)
	if err != nil {
		if errors.Is(err, ErrOPNsensePermit) || errors.Is(err, domain.ErrOPNsenseReceipt) {
			return domain.ErrOPNsenseReadiness
		}
		return err
	}
	if state.installed.Installation.ManagementDigest != o.ManagementDigest || state.receiptDigest != o.ReceiptDigest {
		return domain.ErrOPNsenseReadiness
	}
	update := clientv3.OpPut(state.readyKey, string(raw))
	if before := state.ready; before != nil {
		previous, valid := decodeOPNsenseReadiness(before, head, scope)
		switch {
		case valid && bytes.Equal(before.Value, raw):
			update = clientv3.OpGet(state.readyKey)
		case !valid, previous.Observation.Permit.NodeFence > p.NodeFence,
			!o.Time().After(previous.Observation.Time()):
			return domain.ErrOPNsenseReadiness
		}
	}
	updates := []clientv3.Op{update}
	if state.conflict != nil {
		previous, valid := decodeOPNsenseConflict(state.conflict, head, scope)
		old := previous.Observation
		if state.ready != nil || !valid || old.Permit.NodeFence > p.NodeFence ||
			old.Permit.NodeFence == p.NodeFence && (!reflect.DeepEqual(old.Permit, p) || old.ReceiptDigest != o.ReceiptDigest) ||
			!o.Time().After(old.Time()) {
			return domain.ErrOPNsenseReadiness
		}
		condition, err := s.opnsenseConflictHistory(ctx, state.conflictKey, state.conflict)
		if err != nil {
			if errors.Is(err, domain.ErrOPNsenseConflict) {
				return domain.ErrOPNsenseReadiness
			}
			return err
		}
		state.conditions = append(state.conditions, condition)
		updates = append(updates, clientv3.OpDelete(state.conflictKey))
	}
	if !o.FreshAt(time.Now()) {
		return domain.ErrOPNsenseReadiness
	}
	saved, err := s.txn(ctx).If(state.conditions...).Then(updates...).Commit()
	if err != nil {
		return err
	}
	if !saved.Succeeded {
		return domain.ErrOPNsenseReadiness
	}
	return nil
}

type opnsenseObservationState struct {
	ready, conflict       *mvccpb.KeyValue
	readyKey, conflictKey string
	installed             domain.SignedOPNsenseInstallation
	receiptDigest         string
	conditions            []clientv3.Cmp
}

func (s *Store) readOPNsenseObservationState(ctx context.Context, p domain.OPNsensePlanPermit) (opnsenseObservationState, error) {
	var empty opnsenseObservationState
	scope := p.NodeRecoveryScope
	current, operation := opnsenseAssignmentKeys(s.root, scope, p.OperationID)
	history, watermark := opnsenseReceiptKeys(s.root, scope, p.OperationID)
	keys := opnsensePublicationKeys(s.root, p)
	inputFence := inputFenceKey(inputsKey(keys))
	ready := opnsenseReadinessKey(s.root, scope, p.AuthorityEpoch)
	conflict := opnsenseConflictKey(s.root, scope, p.AuthorityEpoch)
	names := []string{current, operation, history, watermark, keys.current, inputFence, ready, conflict}
	reply, err := s.txn(ctx).Then(routedDependencyReads(names)...).Commit()
	if err != nil {
		return empty, err
	}
	rows, err := transactionReads(reply.Responses, len(names))
	if err != nil {
		return empty, ErrOPNsensePermit
	}
	assigned, valid := decodeOPNsenseRecord(rows[1], scope)
	if !valid || !sameDurableAssignment(rows[0], rows[1]) || !reflect.DeepEqual(assigned.Permit, p) ||
		!durableAuthRecord(rows[4], 8<<10) || rows[4].ModRevision != assigned.ReleaseRevision ||
		!durableAuthRecord(rows[5], 128) || string(rows[5].Value) != assigned.InputFence {
		return empty, ErrOPNsensePermit
	}
	pointer, err := readCurrent(rows[4])
	if err != nil || pointer.WorkID != p.ReleaseWorkID || pointer.Revision != p.TargetRevision {
		return empty, ErrOPNsensePermit
	}
	installed, valid := decodeOPNsenseReceipt(rows[2], s.writer.head, scope)
	if !valid || !sameDurableAssignment(rows[3], rows[2]) || rows[2].CreateRevision <= rows[1].CreateRevision ||
		!reflect.DeepEqual(installed.Installation.Permit, p) {
		return empty, domain.ErrOPNsenseReceipt
	}
	conditions := make([]clientv3.Cmp, 0, len(names)+1)
	for i, name := range names {
		conditions = append(conditions, recordCondition(name, rows[i]))
	}
	return opnsenseObservationState{ready: rows[6], conflict: rows[7], readyKey: ready, conflictKey: conflict,
		installed: installed, receiptDigest: digestBytes(rows[2].Value), conditions: conditions}, nil
}

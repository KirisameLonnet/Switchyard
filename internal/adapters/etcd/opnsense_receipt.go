package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

func opnsenseReceiptKeys(root string, scope domain.NodeRecoveryScope, operation string) (history, watermark string) {
	prefix := root + "/tenants/" + component(scope.TenantID) + "/nodes/" + component(scope.NodeID) + "/namespaces/" + component(scope.NamespaceID)
	return prefix + "/opnsense-receipts/" + component(operation), prefix + "/opnsense-confirmed"
}

func decodeOPNsenseReceipt(row *mvccpb.KeyValue, head WriterHead, scope domain.NodeRecoveryScope) (domain.SignedOPNsenseInstallation, bool) {
	var receipt domain.SignedOPNsenseInstallation
	signer, found := head.routedSigner(scope)
	if !found || !durableAuthRecord(row, maxRoutedReceipt) || json.Unmarshal(row.Value, &receipt) != nil ||
		receipt.Verify(head.AuthorityID, signer) != nil {
		return receipt, false
	}
	canonical, err := json.Marshal(receipt)
	if err != nil || !bytes.Equal(canonical, row.Value) {
		return receipt, false
	}
	p := receipt.Installation.Permit
	_, valid := opnsensePermitExpiry(p)
	return receipt, valid && p.AuthorityEpoch == head.Epoch && p.AuthorityGeneration == head.Generation
}

// RecordOPNsenseInstallation publishes an immutable signed receipt and the
// native scope watermark together while the exact assignment is still live.
func (s *Store) RecordOPNsenseInstallation(ctx context.Context, receipt domain.SignedOPNsenseInstallation) error {
	if s == nil || s.writer == nil || ctx == nil {
		return ErrWriterClosed
	}
	p := receipt.Installation.Permit
	head := s.writer.head
	signer, found := head.routedSigner(p.NodeRecoveryScope)
	if _, valid := opnsensePermitExpiry(p); !valid || !found || p.AuthorityEpoch != head.Epoch ||
		p.AuthorityGeneration != head.Generation || receipt.Verify(head.AuthorityID, signer) != nil {
		return domain.ErrOPNsenseReceipt
	}
	raw, err := json.Marshal(receipt)
	if err != nil || len(raw) > maxRoutedReceipt {
		return domain.ErrOPNsenseReceipt
	}
	for range 2 {
		retry, err := s.recordOPNsenseInstallation(ctx, p, raw)
		if !retry {
			return err
		}
	}
	return domain.ErrOPNsenseReceipt
}

func (s *Store) recordOPNsenseInstallation(ctx context.Context, p domain.OPNsensePlanPermit, raw []byte) (bool, error) {
	key, operation := opnsenseAssignmentKeys(s.root, p.NodeRecoveryScope, p.OperationID)
	history, watermark := opnsenseReceiptKeys(s.root, p.NodeRecoveryScope, p.OperationID)
	keys := opnsensePublicationKeys(s.root, p)
	fence := inputFenceKey(inputsKey(keys))
	names := []string{key, operation, history, watermark, keys.current, fence}
	reply, err := s.txn(ctx).Then(routedDependencyReads(names)...).Commit()
	if err != nil {
		return false, err
	}
	rows, err := transactionReads(reply.Responses, len(names))
	if err != nil {
		return false, domain.ErrOPNsenseReceipt
	}
	current, assigned, known, installed, pointer, inputFence := rows[0], rows[1], rows[2], rows[3], rows[4], rows[5]
	record, valid := decodeOPNsenseRecord(assigned, p.NodeRecoveryScope)
	head := s.writer.head
	if !immutableKV(assigned) || !valid || !reflect.DeepEqual(record.Permit, p) {
		return false, domain.ErrOPNsenseReceipt
	}
	if known != nil {
		if !durableAuthRecord(known, maxRoutedReceipt) || !immutableKV(known) ||
			known.ModRevision <= assigned.ModRevision || !bytes.Equal(known.Value, raw) {
			return false, domain.ErrOPNsenseReceipt
		}
		return false, nil
	}
	if !sameDurableAssignment(current, assigned) || !currentOPNsensePermit(p, head, time.Now()) ||
		!durableAuthRecord(pointer, 8<<10) || pointer.ModRevision != record.ReleaseRevision ||
		!durableAuthRecord(inputFence, 128) || string(inputFence.Value) != record.InputFence {
		return false, domain.ErrOPNsenseReceipt
	}
	selected, err := readCurrent(pointer)
	if err != nil || selected.Revision != p.TargetRevision || selected.WorkID != p.ReleaseWorkID {
		return false, domain.ErrOPNsenseReceipt
	}
	conditions := make([]clientv3.Cmp, 0, len(names)+1)
	conditions = append(conditions, recordCondition(routeStageAssignmentKey(s.root, p.NodeRecoveryScope), nil))
	for i, name := range names {
		conditions = append(conditions, recordCondition(name, rows[i]))
	}
	if installed == nil {
		if p.ExpectedCurrentRevision != 0 {
			return false, domain.ErrOPNsenseReceipt
		}
	} else {
		condition, err := s.previousOPNsenseReceipt(ctx, p, installed, watermark)
		if err != nil {
			return false, err
		}
		conditions = append(conditions, condition)
	}
	checks, err := s.recheckReleaseDependencies(ctx, opnsenseDependencyIdentity(p), record.Dependencies)
	if err != nil || !checks.fresh() {
		return false, errors.Join(domain.ErrOPNsenseReceipt, ErrRoutedDependency)
	}
	if !currentOPNsensePermit(p, head, time.Now()) || !checks.fresh() {
		return false, domain.ErrOPNsenseReceipt
	}
	conditions = append(conditions, checks.conditions...)
	committed, err := s.txn(ctx).If(conditions...).Then(
		clientv3.OpPut(history, string(raw)), clientv3.OpPut(watermark, string(raw)),
	).Commit()
	return err == nil && !committed.Succeeded, err
}

func (s *Store) previousOPNsenseReceipt(ctx context.Context, next domain.OPNsensePlanPermit, installed *mvccpb.KeyValue,
	watermark string,
) (clientv3.Cmp, error) {
	proof, valid := decodeOPNsenseReceipt(installed, s.writer.head, next.NodeRecoveryScope)
	if !valid || !opnsenseReceiptPrecedes(proof.Installation.Permit, next) {
		return clientv3.Cmp{}, domain.ErrOPNsenseReceipt
	}
	return s.opnsenseReceiptHistory(ctx, proof.Installation.Permit, installed, watermark)
}

func opnsenseReceiptPrecedes(prior, next domain.OPNsensePlanPermit) bool {
	return prior.TargetRevision == next.ExpectedCurrentRevision && prior.ReleaseResourceID == next.ReleaseResourceID &&
		prior.NodeFence < next.NodeFence && prior.OperationID != next.OperationID
}

// Activation pins either a genuinely unconfirmed first install or the exact
// signed baseline. An exact replay can use its own committed receipt.
func (s *Store) opnsenseActivationConditions(ctx context.Context, p domain.OPNsensePlanPermit) ([]clientv3.Cmp, bool, error) {
	_, watermark := opnsenseReceiptKeys(s.root, p.NodeRecoveryScope, p.OperationID)
	reply, err := s.txn(ctx).Then(clientv3.OpGet(watermark)).Commit()
	if err != nil {
		return nil, false, err
	}
	rows, err := transactionReads(reply.Responses, 1)
	if err != nil {
		return nil, false, err
	}
	installed := rows[0]
	if installed == nil && p.ExpectedCurrentRevision == 0 {
		return []clientv3.Cmp{recordCondition(watermark, nil)}, true, nil
	}
	proof, valid := decodeOPNsenseReceipt(installed, s.writer.head, p.NodeRecoveryScope)
	prior := proof.Installation.Permit
	if !valid || !(opnsenseReceiptPrecedes(prior, p) || reflect.DeepEqual(prior, p)) {
		return nil, false, domain.ErrOPNsenseReceipt
	}
	history, err := s.opnsenseReceiptHistory(ctx, prior, installed, watermark)
	if err != nil {
		return nil, false, err
	}
	return []clientv3.Cmp{recordCondition(watermark, installed), history}, false, nil
}

func (s *Store) opnsenseReceiptHistory(ctx context.Context, p domain.OPNsensePlanPermit, installed *mvccpb.KeyValue,
	watermark string,
) (clientv3.Cmp, error) {
	key, _ := opnsenseReceiptKeys(s.root, p.NodeRecoveryScope, p.OperationID)
	reply, err := s.txn(ctx).If(recordCondition(watermark, installed)).Then(clientv3.OpGet(key)).Commit()
	if err != nil || !reply.Succeeded {
		return clientv3.Cmp{}, domain.ErrOPNsenseReceipt
	}
	rows, err := transactionReads(reply.Responses, 1)
	if err != nil || !sameDurableAssignment(installed, rows[0]) {
		return clientv3.Cmp{}, domain.ErrOPNsenseReceipt
	}
	return recordCondition(key, rows[0]), nil
}

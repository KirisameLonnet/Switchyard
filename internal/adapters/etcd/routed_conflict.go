package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

func routedConflictKey(root string, scope domain.NodeRecoveryScope) string {
	ready := routedReadyKey(root, scope.TenantID, scope.NodeID, scope.NamespaceID)
	return strings.TrimSuffix(ready, "/routed-ready") + "/routed-conflict"
}

func routedConflictHistoryKey(conflictKey, operation string) string {
	return conflictKey + "/" + component(operation)
}

// RecordRoutedConflict withdraws exactly the gate backed by the conflicting
// installation. Its original signed receipt and the immutable audit record
// remain available after recovery.
func (s *Store) RecordRoutedConflict(ctx context.Context, signed domain.SignedRoutedConflict) error {
	if s == nil || s.writer == nil || ctx == nil {
		return ErrWriterClosed
	}
	p := signed.Observation.Permit
	head := s.writer.head
	signer, found := head.routedSigner(p.RecoveryScope())
	if _, valid := routedPermitExpiry(p); !valid || !found || head.Epoch != p.AuthorityEpoch ||
		head.Generation != p.AuthorityGeneration || signed.Verify(head.AuthorityID, signer) != nil {
		return domain.ErrRoutedConflictProof
	}
	raw, err := json.Marshal(signed)
	if err != nil || len(raw) > maxRoutedReceipt {
		return domain.ErrRoutedConflictProof
	}
	for range 2 {
		retry, err := s.recordRoutedConflict(ctx, signed.Observation, signer, raw)
		if !retry {
			return err
		}
	}
	return domain.ErrRoutedConflictProof
}

func (s *Store) recordRoutedConflict(ctx context.Context, observation domain.RoutedConflictObservation, signer domain.NodeRecoverySigner,
	raw []byte,
) (bool, error) {
	p := observation.Permit
	receipt, watermark := routedReceiptKeys(s.root, p)
	ready := routedReadyKey(s.root, p.TenantID, p.NodeID, p.NamespaceID)
	conflict := routedConflictKey(s.root, p.RecoveryScope())
	history := routedConflictHistoryKey(conflict, p.OperationID)
	keys := []string{receipt, watermark, ready, conflict, history}
	result, err := s.txn(ctx).Then(routedDependencyReads(keys)...).Commit()
	if err != nil {
		return false, err
	}
	rows, err := transactionReads(result.Responses, len(keys))
	if err != nil || !sameDurableAssignment(rows[1], rows[0]) || !durableAuthRecord(rows[1], maxRoutedReceipt) ||
		observation.ReceiptDigest != digestBytes(rows[1].Value) {
		return false, domain.ErrRoutedConflictProof
	}
	var installed domain.SignedRoutedInstallation
	if decode(rows[1].Value, &installed) != nil || !reflect.DeepEqual(installed.Installation.Permit, p) ||
		installed.Verify(s.writer.head.AuthorityID, signer) != nil {
		return false, domain.ErrRoutedConflictProof
	}
	gate, active, previous := rows[2], rows[3], rows[4]
	if active != nil || previous != nil {
		if gate != nil || !sameDurableAssignment(active, previous) || active.ModRevision <= rows[1].ModRevision ||
			!bytes.Equal(active.Value, raw) {
			return false, domain.ErrRoutedConflictProof
		}
		return false, nil
	}
	if gate != nil && (!durableAuthRecord(gate, 64) || gate.ModRevision != rows[1].ModRevision || string(gate.Value) != observation.ReceiptDigest) {
		return false, domain.ErrRoutedConflictProof
	}
	guards := make([]clientv3.Cmp, 0, len(keys))
	for index, key := range keys {
		guards = append(guards, recordCondition(key, rows[index]))
	}
	committed, err := s.txn(ctx).If(guards...).Then(clientv3.OpPut(conflict, string(raw)), clientv3.OpPut(history, string(raw)), clientv3.OpDelete(ready)).Commit()
	return err == nil && !committed.Succeeded, err
}

func (s *Store) routedConflictForWatermark(row, watermark *mvccpb.KeyValue, installed domain.SignedRoutedInstallation) (string, bool) {
	var signed domain.SignedRoutedConflict
	if !durableAuthRecord(row, maxRoutedReceipt) || !durableAuthRecord(watermark, maxRoutedReceipt) ||
		row.ModRevision <= watermark.ModRevision || decode(row.Value, &signed) != nil ||
		!reflect.DeepEqual(signed.Observation.Permit, installed.Installation.Permit) ||
		signed.Observation.ReceiptDigest != digestBytes(watermark.Value) {
		return "", false
	}
	signer, found := s.writer.head.routedSigner(signed.Observation.Permit.RecoveryScope())
	return signed.Observation.Reason, found && signed.Verify(s.writer.head.AuthorityID, signer) == nil
}

package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

const maxRoutedReceipt = 16 << 10

func validRoutedSigners(signers []domain.NodeRecoverySigner) bool {
	if !validRecoverySigners(signers) {
		return false
	}
	keys := make(map[string]bool, len(signers))
	for _, signer := range signers {
		if keys[signer.PublicKey] {
			return false
		}
		keys[signer.PublicKey] = true
	}
	return true
}

func (h WriterHead) routedSigner(scope domain.NodeRecoveryScope) (domain.NodeRecoverySigner, bool) {
	index := slices.IndexFunc(h.RoutedSigners, func(signer domain.NodeRecoverySigner) bool { return signer.Scope == scope })
	if index < 0 {
		return domain.NodeRecoverySigner{}, false
	}
	return h.RoutedSigners[index], true
}

func (a *NodeBlockAuthority) RoutedReceiptSigner(ctx context.Context, scope domain.NodeRecoveryScope) (domain.NodeRecoverySigner, error) {
	if a == nil || a.fence == nil || ctx == nil || a.fence.check(ctx) != nil {
		return domain.NodeRecoverySigner{}, ErrWriterClosed
	}
	signer, found := a.fence.head.routedSigner(scope)
	if !found {
		return domain.NodeRecoverySigner{}, domain.ErrRoutedReceipt
	}
	return signer, nil
}

func routedReceiptKeys(root string, p domain.RoutedPlanPermit) (receipt, watermark string) {
	tenant := root + "/tenants/" + component(p.TenantID)
	scope := tenant + "/nodes/" + component(p.NodeID) + "/namespaces/" + component(p.NamespaceID)
	receiptScope := tenant
	if p.ScopedOperation {
		receiptScope = scope
	}
	return receiptScope + "/routed-receipts/" + component(p.OperationID), scope + "/routed-confirmed"
}

// RecordRoutedInstallation publishes the signed observation and the current
// scope waterline in one fenced transaction. A replay returns only the exact
// immutable historical result, even when its permit has since changed.
func (s *Store) RecordRoutedInstallation(ctx context.Context, receipt domain.SignedRoutedInstallation) error {
	if s == nil || s.writer == nil || ctx == nil {
		return ErrWriterClosed
	}
	p := receipt.Installation.Permit
	head := s.writer.head
	signer, found := head.routedSigner(p.RecoveryScope())
	if _, valid := routedPermitExpiry(p); !valid || !found || head.Epoch != p.AuthorityEpoch ||
		head.Generation != p.AuthorityGeneration || receipt.Verify(head.AuthorityID, signer) != nil {
		return domain.ErrRoutedReceipt
	}
	raw, err := json.Marshal(receipt)
	if err != nil || len(raw) > maxRoutedReceipt {
		return domain.ErrRoutedReceipt
	}
	// Concurrent reports of an identical receipt may both see an empty key.
	// Re-read after one failed compare to return its exact persisted result.
	for range 2 {
		retry, err := s.recordRoutedInstallation(ctx, p, signer, raw)
		if !retry {
			return err
		}
	}
	return domain.ErrRoutedReceipt
}

func (s *Store) recordRoutedInstallation(ctx context.Context, p domain.RoutedPlanPermit, signer domain.NodeRecoverySigner, raw []byte) (retry bool, err error) {
	key, operation := routedAssignmentKeys(s.root, p)
	receipt, watermark := routedReceiptKeys(s.root, p)
	conflict := routedConflictKey(s.root, p.RecoveryScope())
	reply, err := s.txn(ctx).Then(clientv3.OpGet(key), clientv3.OpGet(operation), clientv3.OpGet(receipt), clientv3.OpGet(watermark), clientv3.OpGet(conflict)).Commit()
	if err != nil {
		return false, err
	}
	records, err := transactionReads(reply.Responses, 5)
	if err != nil {
		return false, domain.ErrRoutedReceipt
	}
	current, assigned, known, installed := records[0], records[1], records[2], records[3]
	r, valid := decodeRoutedRecord(assigned, p.TenantID, p.NodeID, p.NamespaceID)
	if !immutableKV(assigned) || !valid || !reflect.DeepEqual(p, r.Permit) {
		return false, domain.ErrRoutedReceipt
	}
	if known != nil {
		if !durableAuthRecord(known, maxRoutedReceipt) || !immutableKV(known) || known.ModRevision <= assigned.ModRevision || !bytes.Equal(known.Value, raw) {
			return false, domain.ErrRoutedReceipt
		}
		return false, nil
	}
	if !sameDurableAssignment(current, assigned) || !currentRoutedPermit(p, s.writer.head, time.Now()) ||
		!routedLeasesMatch(p.Leases, r.Artifact.Plan.Program) ||
		compiler.VerifyLinuxHostNodeArtifact(r.Artifact, p.TenantID, p.NodeID, p.NamespaceID, p.PlanHash) != nil {
		return false, domain.ErrRoutedReceipt
	}
	conditions := []clientv3.Cmp{recordCondition(key, current), recordCondition(operation, assigned),
		recordCondition(receipt, nil), recordCondition(watermark, installed), recordCondition(conflict, records[4])}
	if installed != nil {
		previousKey, err := s.verifyRoutedWatermark(ctx, p, signer, installed, records[4])
		if err != nil {
			return false, err
		}
		conditions = append(conditions, previousKey)
	} else if records[4] != nil {
		return false, domain.ErrRoutedReceipt
	}
	keys := publishedRoutedKeys(s.root, p)
	inputFence := inputFenceKey(inputsKey(keys))
	conditions = append(conditions, clientv3.Compare(clientv3.ModRevision(keys.current), "=", r.ReleaseRevision),
		clientv3.Compare(clientv3.LeaseValue(keys.current), "=", 0), clientv3.Compare(clientv3.Value(inputFence), "=", r.InputFence),
		clientv3.Compare(clientv3.LeaseValue(inputFence), "=", 0))
	conditions = append(conditions, routedDependencyConditions(s.root, p.TenantID, r.Dependencies)...)
	if !currentRoutedPermit(p, s.writer.head, time.Now()) {
		return false, domain.ErrRoutedReceipt
	}
	ready := routedReadyKey(s.root, p.TenantID, p.NodeID, p.NamespaceID)
	writes := []clientv3.Op{clientv3.OpPut(receipt, string(raw)), clientv3.OpPut(watermark, string(raw)), clientv3.OpPut(ready, digestBytes(raw))}
	if records[4] != nil {
		writes = append(writes, clientv3.OpDelete(conflict))
	}
	committed, err := s.txn(ctx).If(conditions...).Then(writes...).Commit()
	return err == nil && !committed.Succeeded, err
}

func (s *Store) verifyRoutedWatermark(ctx context.Context, next domain.RoutedPlanPermit, signer domain.NodeRecoverySigner,
	watermark, conflict *mvccpb.KeyValue,
) (clientv3.Cmp, error) {
	var empty clientv3.Cmp
	var previous domain.SignedRoutedInstallation
	if !durableAuthRecord(watermark, maxRoutedReceipt) || decode(watermark.Value, &previous) != nil ||
		previous.Verify(s.writer.head.AuthorityID, signer) != nil {
		return empty, domain.ErrRoutedReceipt
	}
	if conflict != nil {
		if _, valid := s.routedConflictForWatermark(conflict, watermark, previous); !valid {
			return empty, domain.ErrRoutedReceipt
		}
	}
	p := previous.Installation.Permit
	if _, valid := routedPermitExpiry(p); !valid || p.ReleaseResourceID != next.ReleaseResourceID ||
		p.AuthorityGeneration > next.AuthorityGeneration || p.AuthorityGeneration == next.AuthorityGeneration && p.AuthorityEpoch != next.AuthorityEpoch ||
		p.NodeFence >= next.NodeFence || p.TargetRevision > next.TargetRevision ||
		p.TargetRevision < next.TargetRevision && p.TargetRevision > next.ExpectedCurrentRevision {
		return empty, domain.ErrRoutedReceipt
	}
	receipt, _ := routedReceiptKeys(s.root, p)
	reply, err := s.txn(ctx).Then(clientv3.OpGet(receipt)).Commit()
	if err != nil {
		return empty, err
	}
	rows, err := transactionReads(reply.Responses, 1)
	if err != nil || !durableAuthRecord(rows[0], maxRoutedReceipt) || !sameDurableAssignment(watermark, rows[0]) {
		return empty, domain.ErrRoutedReceipt
	}
	return recordCondition(receipt, rows[0]), nil
}

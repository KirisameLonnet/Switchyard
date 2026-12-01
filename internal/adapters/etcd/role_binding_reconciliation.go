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

type bindingReconciliationRead struct {
	assignment RoleBindingAssignment
	keys       []string
	rows       []*mvccpb.KeyValue
}

func (s *Store) readExpiredBinding(ctx context.Context, proof domain.SignedRoleBindingInstallation) (bindingReconciliationRead, error) {
	var empty bindingReconciliationRead
	if s == nil || s.writer == nil || ctx == nil {
		return empty, domain.ErrRoleBindingInstallation
	}
	p := proof.Installation.Permit
	head := s.writer.head
	signer, ok := head.routedSigner(p.RecoveryScope())
	if !ok || p.AuthorityEpoch != head.Epoch || p.AuthorityGeneration != head.Generation || proof.Verify(head.AuthorityID, signer) != nil {
		return empty, domain.ErrRoleBindingInstallation
	}
	deadline, _ := time.Parse(time.RFC3339, p.ExpiresAt)
	if time.Now().Before(deadline) {
		return empty, domain.ErrRoleBindingInstallation
	}
	current, operation, receipt, watermark := bindingInstallationKeys(s.root, p)
	keys := []string{current, operation, receipt, watermark, receipt + "/expiry-reconciliation"}
	reply, err := s.txn(ctx).Then(routedDependencyReads(keys)...).Commit()
	if err != nil {
		return empty, err
	}
	rows, err := transactionReads(reply.Responses, len(keys))
	if err != nil {
		return empty, err
	}
	a, ok := decodeBindingAssignment(rows[1])
	if !ok || !immutableKV(rows[1]) || a.Permit != p {
		return empty, domain.ErrRoleBindingInstallation
	}
	if _, err := bindingArtifact(a); err != nil {
		return empty, err
	}
	return bindingReconciliationRead{assignment: a, keys: keys, rows: rows}, nil
}

func (s *Store) pinPendingBindingReconciliation(ctx context.Context, read bindingReconciliationRead) ([]clientv3.Cmp, error) {
	a, rows := read.assignment, read.rows
	if !sameDurableAssignment(rows[0], rows[1]) || rows[2] != nil || rows[4] != nil {
		return nil, domain.ErrRoleBindingInstallation
	}
	p := a.Permit
	conditions, err := s.pinBindingReleaseHistory(ctx, p)
	if err != nil {
		return nil, err
	}
	if a.Predecessor != nil {
		old := a.Predecessor.Installation.Permit
		if old.ResourceID != p.ResourceID || old.RecoveryScope() != p.RecoveryScope() || old.TargetRevision != p.ExpectedCurrentRevision ||
			old.NodeFence >= p.NodeFence || rows[3] == nil || digestBytes(rows[3].Value) != p.PreviousReceiptSHA256 {
			return nil, domain.ErrRoleBindingInstallation
		}
		history, err := s.pinBindingReceiptHistory(ctx, *a.Predecessor, rows[3])
		if err != nil {
			return nil, err
		}
		conditions = append(conditions, history...)
	} else if rows[3] != nil || p.ExpectedCurrentRevision != 0 {
		return nil, domain.ErrRoleBindingInstallation
	}
	for i, key := range read.keys {
		conditions = append(conditions, recordCondition(key, rows[i]))
	}
	return conditions, nil
}

func (s *Store) ClaimExpiredRoleBindingReconciliation(ctx context.Context, proof domain.SignedRoleBindingInstallation) ([]byte, error) {
	read, err := s.readExpiredBinding(ctx, proof)
	if err != nil {
		return nil, err
	}
	conditions, err := s.pinPendingBindingReconciliation(ctx, read)
	if err != nil {
		return nil, err
	}
	reply, err := s.txn(ctx).If(conditions...).Then(clientv3.OpGet(read.keys[0])).Commit()
	if err != nil {
		return nil, err
	}
	if !reply.Succeeded {
		return nil, domain.ErrRoleBindingInstallation
	}
	return read.assignment.Artifact, nil
}

func (s *Store) RecordExpiredRoleBindingReconciliation(ctx context.Context, signed domain.SignedRoleBindingObservation) error {
	o := signed.Observation
	r := o.Installation
	read, err := s.readExpiredBinding(ctx, r)
	if err != nil {
		return err
	}
	p := read.assignment.Permit
	signer, ok := s.writer.head.routedSigner(p.RecoveryScope())
	if !ok || o.State != domain.RoleBindingNativeMatched || signed.Verify(s.writer.head.AuthorityID, signer) != nil {
		return domain.ErrRoleBindingInstallation
	}
	raw, err := json.Marshal(signed)
	if err != nil || len(raw) > maxRoutedReceipt {
		return domain.ErrRoleBindingInstallation
	}
	rows := read.rows
	if rows[4] != nil {
		recorded, ok := verifiedBindingReceipt(rows[2], s.writer.head, p)
		if !ok || recorded != r || !immutableKV(rows[2]) || !immutableKV(rows[4]) ||
			rows[2].CreateRevision <= rows[1].CreateRevision || rows[2].CreateRevision != rows[4].CreateRevision || !bytes.Equal(raw, rows[4].Value) {
			return domain.ErrRoleBindingInstallation
		}
		return nil
	}
	deadline, _ := time.Parse(time.RFC3339, p.ExpiresAt)
	at, _ := time.Parse(time.RFC3339Nano, o.ObservedAt)
	conditions, err := s.pinPendingBindingReconciliation(ctx, read)
	if err != nil {
		return err
	}
	if at.Before(deadline) || !bindingObservationFresh(o, time.Now()) {
		return domain.ErrRoleBindingInstallation
	}
	receipt, _ := json.Marshal(r)
	reply, err := s.txn(ctx).If(conditions...).Then(
		clientv3.OpPut(read.keys[2], string(receipt)),
		clientv3.OpPut(read.keys[3], string(receipt)),
		clientv3.OpPut(read.keys[4], string(raw)),
	).Commit()
	if err != nil {
		return err
	}
	if !reply.Succeeded {
		return domain.ErrRoleBindingInstallation
	}
	return nil
}

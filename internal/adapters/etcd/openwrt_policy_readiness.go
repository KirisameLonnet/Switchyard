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

func openWrtPolicyReadinessKey(root string, scope domain.NodeRecoveryScope, epoch string) string {
	return blockPermitKey(root, scope.TenantID, scope.NodeID, scope.NamespaceID) + "-policy-readiness/" + component(epoch)
}

func decodeOpenWrtPolicyReadiness(row *mvccpb.KeyValue, head WriterHead, scope domain.NodeRecoveryScope) (domain.OpenWrtPolicyReadiness, bool) {
	var proof domain.SignedOpenWrtPolicyReadiness
	signer, present := head.routedSigner(scope)
	if !present || !durableAuthRecord(row, maxRoutedReceipt) || decode(row.Value, &proof) != nil || proof.Verify(head.AuthorityID, signer) != nil {
		return domain.OpenWrtPolicyReadiness{}, false
	}
	o := proof.Observation
	_, valid := blockPermitExpiry(o.Permit, head.Epoch)
	return o, valid && o.AuthorityGeneration == head.Generation
}

func (s *Store) RecordOpenWrtPolicyReadiness(ctx context.Context, proof domain.SignedOpenWrtPolicyReadiness) error {
	if s == nil || s.writer == nil || ctx == nil {
		return ErrWriterClosed
	}
	o, head := proof.Observation, s.writer.head
	p := o.Permit
	scope := p.RecoveryScope()
	signer, present := head.routedSigner(scope)
	if !present || o.AuthorityGeneration != head.Generation || !o.FreshAt(time.Now()) || proof.Verify(head.AuthorityID, signer) != nil {
		return domain.ErrOpenWrtPolicyReadiness
	}
	raw, err := json.Marshal(proof)
	if err != nil || len(raw) > maxRoutedReceipt {
		return domain.ErrOpenWrtPolicyReadiness
	}
	history, watermark := openWrtRoutedReceiptKeys(s.root, scope, p.OperationID)
	current := openWrtPolicyCurrentKey(s.root, scope)
	release := publishedBlockKeys(s.root, p).current
	ready := openWrtPolicyReadinessKey(s.root, scope, head.Epoch)
	names := []string{current, watermark, history, release, ready}
	initial, err := s.txn(ctx).Then(routedDependencyReads(names)...).Commit()
	if err != nil {
		return err
	}
	rows, err := transactionReads(initial.Responses, len(names))
	if err != nil {
		return domain.ErrOpenWrtPolicyReadiness
	}
	assignment, valid := decodeOpenWrtPolicyCurrent(rows[0], head, scope)
	var installed domain.SignedOpenWrtRoutedInstallation
	if !valid || assignment != p || !sameDurableAssignment(rows[1], rows[2]) ||
		!durableAuthRecord(rows[1], maxRoutedReceipt) || decode(rows[1].Value, &installed) != nil ||
		installed.Installation.Permit != p || !validOpenWrtRoutedReceipt(installed, head, scope) ||
		o.ReceiptDigest != digestBytes(rows[1].Value) || rows[1].ModRevision <= rows[0].ModRevision {
		return domain.ErrOpenWrtPolicyReadiness
	}
	active, err := readCurrent(rows[3])
	if err != nil || !durableAuthRecord(rows[3], 8<<10) || active.Revision != p.TargetRevision || active.WorkID != p.ReleaseWorkID {
		return domain.ErrOpenWrtPolicyReadiness
	}
	if before := rows[4]; before != nil && !bytes.Equal(before.Value, raw) {
		previous, valid := decodeOpenWrtPolicyReadiness(before, head, scope)
		if !valid || previous.Permit.TargetRevision > p.TargetRevision || !o.Time().After(previous.Time()) {
			return domain.ErrOpenWrtPolicyReadiness
		}
	}
	write := clientv3.OpPut(ready, string(raw))
	if rows[4] != nil && bytes.Equal(rows[4].Value, raw) {
		write = clientv3.OpGet(ready)
	}
	conditions := make([]clientv3.Cmp, 0, len(names))
	for i, name := range names {
		conditions = append(conditions, recordCondition(name, rows[i]))
	}
	if !o.FreshAt(time.Now()) {
		return domain.ErrOpenWrtPolicyReadiness
	}
	saved, err := s.txn(ctx).If(conditions...).Then(write).Commit()
	if err != nil {
		return err
	}
	if !saved.Succeeded {
		return domain.ErrOpenWrtPolicyReadiness
	}
	return nil
}

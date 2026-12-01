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

func openWrtRoutedReceiptKeys(root string, scope domain.NodeRecoveryScope, operation string) (history, watermark string) {
	prefix := blockPermitKey(root, scope.TenantID, scope.NodeID, scope.NamespaceID)
	return prefix + "-routed-receipt/" + component(operation), prefix + "-routed-confirmed"
}

func validOpenWrtRoutedReceipt(proof domain.SignedOpenWrtRoutedInstallation, head WriterHead, scope domain.NodeRecoveryScope) bool {
	i := proof.Installation
	_, valid := blockPermitExpiry(i.Permit, head.Epoch)
	signer, found := head.routedSigner(scope)
	return valid && found && i.AuthorityGeneration == head.Generation && proof.Verify(head.AuthorityID, signer) == nil
}

func (s *Store) RecordOpenWrtRoutedInstallation(ctx context.Context, proof domain.SignedOpenWrtRoutedInstallation) error {
	if s == nil || s.writer == nil || ctx == nil {
		return ErrWriterClosed
	}
	i := proof.Installation
	if !validOpenWrtRoutedReceipt(proof, s.writer.head, i.Scope()) {
		return domain.ErrOpenWrtRoutedReceipt
	}
	raw, err := json.Marshal(proof)
	if err != nil || len(raw) > maxRoutedReceipt {
		return domain.ErrOpenWrtRoutedReceipt
	}
	for range 2 {
		retry, err := s.recordOpenWrtRoutedInstallation(ctx, i, raw)
		if !retry {
			return err
		}
	}
	return domain.ErrOpenWrtRoutedReceipt
}

func (s *Store) recordOpenWrtRoutedInstallation(ctx context.Context, i domain.OpenWrtRoutedInstallation, raw []byte) (bool, error) {
	p := i.Permit
	if p.Platform == domain.InitialBlockOpenWrtPolicy {
		return s.recordOpenWrtPolicyInstallation(ctx, i, raw)
	}
	history, watermark := openWrtRoutedReceiptKeys(s.root, i.Scope(), p.OperationID)
	reply, err := s.txn(ctx).Then(clientv3.OpGet(history), clientv3.OpGet(watermark)).Commit()
	if err != nil {
		return false, err
	}
	rows, err := transactionReads(reply.Responses, 2)
	if err != nil {
		return false, domain.ErrOpenWrtRoutedReceipt
	}
	if rows[0] != nil || rows[1] != nil {
		if !sameDurableAssignment(rows[1], rows[0]) || !bytes.Equal(rows[0].Value, raw) {
			return false, domain.ErrOpenWrtRoutedReceipt
		}
		return false, nil
	}
	key := blockAssignmentKey(s.root, p)
	operation := blockOperationKey(s.root, p.TenantID, p.OperationID)
	reply, err = s.txn(ctx).Then(clientv3.OpGet(key), clientv3.OpGet(operation)).Commit()
	if err != nil {
		return false, err
	}
	permit, err := readBlockPermit(reply, key, p.TenantID, p.NodeID, p.NamespaceID, p.OperationID)
	if err != nil || permit != p {
		return false, domain.ErrOpenWrtRoutedReceipt
	}
	claimed, err := transactionReads(reply.Responses, 2)
	if err != nil {
		return false, domain.ErrOpenWrtRoutedReceipt
	}
	a, err := s.readOpenWrtRoutedAssignment(ctx, key, operation, p, claimed[0], claimed[1])
	if err != nil || !validBlockPermit(p, s.writer.epoch, time.Now()) {
		return false, domain.ErrOpenWrtRoutedReceipt
	}
	prepared := a.artifact.Plan.Capability.Preparation
	if i.DefinitionsDigest != prepared.CandidateDefinitionsDigest || i.ForwardJumpDigest != prepared.Expected.JumpDigest ||
		i.ClassifierJumpDigest != prepared.ClassifierJumpDigest || i.RoutingDigest != prepared.RoutingDigest || i.ReplyDigest != prepared.ReplyDigest ||
		i.ManagementDigest != a.OpenWrtPredecessor.Installation.ManagementDigest {
		return false, domain.ErrOpenWrtRoutedReceipt
	}
	conditions := append(a.conditions, recordCondition(history, nil), recordCondition(watermark, nil))
	written, err := s.txn(ctx).If(conditions...).Then(clientv3.OpPut(history, string(raw)), clientv3.OpPut(watermark, string(raw))).Commit()
	return err == nil && !written.Succeeded, err
}

func (s *Store) openWrtRoutedWorkReadback(node *domain.RoutedNodeStatus, work workRecord, desired uint64, scope domain.NodeRecoveryScope,
	watermark *mvccpb.KeyValue,
) string {
	node.Phase = domain.RoutedInstallUnknown
	var proof domain.SignedOpenWrtRoutedInstallation
	if !durableAuthRecord(watermark, maxRoutedReceipt) || decode(watermark.Value, &proof) != nil || !validOpenWrtRoutedReceipt(proof, s.writer.head, scope) {
		return ""
	}
	i := proof.Installation
	p := i.Permit
	if p.ReleaseResourceID != work.ResourceID || p.TargetRevision > desired ||
		p.TargetRevision == work.Revision && (p.ReleaseWorkID != work.WorkID || p.PlanHash != work.PlanHash || p.ArtifactDigest != work.ArtifactDigest) {
		return ""
	}
	node.ConfirmedRevision = p.TargetRevision
	node.ObservedDigest = digestBytes([]byte("switchyard.openwrt-routed-readback.v1\x00" + i.DefinitionsDigest + i.ForwardDigest +
		i.ClassifierDigest + i.RoutingDigest + i.ReplyDigest + i.ManagementDigest))
	switch {
	case p.TargetRevision == work.Revision:
		node.Phase = domain.RoutedInstallConfirmed
	case p.TargetRevision > work.Revision:
		node.Phase = domain.RoutedInstallSuperseded
	default:
		node.Phase = domain.RoutedInstallAwaiting
	}
	history, _ := openWrtRoutedReceiptKeys(s.root, scope, p.OperationID)
	return history
}

package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func openWrtBlockReceiptKeys(root string, scope domain.NodeRecoveryScope, operation string) (history, watermark string) {
	prefix := blockPermitKey(root, scope.TenantID, scope.NodeID, scope.NamespaceID)
	return prefix + "-receipt/" + component(operation), prefix + "-confirmed"
}

func validOpenWrtBlockReceipt(proof domain.SignedOpenWrtBlockInstallation, head WriterHead, scope domain.NodeRecoveryScope) bool {
	installation := proof.Installation
	_, valid := blockPermitExpiry(installation.Permit, head.Epoch)
	signer, found := head.routedSigner(scope)
	return valid && found && installation.AuthorityGeneration == head.Generation && proof.Verify(head.AuthorityID, signer) == nil
}

// RecordOpenWrtBlockInstallation atomically confirms a scoped fw4
// installation against the exact assignment, inputs and released declaration.
func (s *Store) RecordOpenWrtBlockInstallation(ctx context.Context, proof domain.SignedOpenWrtBlockInstallation) error {
	if s == nil || s.writer == nil || ctx == nil {
		return ErrWriterClosed
	}
	installation := proof.Installation
	scope := installation.Scope()
	if !validOpenWrtBlockReceipt(proof, s.writer.head, scope) {
		return domain.ErrOpenWrtBlockReceipt
	}
	raw, err := json.Marshal(proof)
	if err != nil || len(raw) > maxRoutedReceipt {
		return domain.ErrOpenWrtBlockReceipt
	}
	for range 2 {
		retry, err := s.recordOpenWrtBlockInstallation(ctx, installation, raw)
		if !retry {
			return err
		}
	}
	return domain.ErrOpenWrtBlockReceipt
}

func (s *Store) recordOpenWrtBlockInstallation(ctx context.Context, installation domain.OpenWrtBlockInstallation, raw []byte) (bool, error) {
	p := installation.Permit
	key := blockAssignmentKey(s.root, p)
	operation := blockOperationKey(s.root, p.TenantID, p.OperationID)
	history, watermark := openWrtBlockReceiptKeys(s.root, installation.Scope(), p.OperationID)
	response, err := s.txn(ctx).Then(clientv3.OpGet(history), clientv3.OpGet(watermark)).Commit()
	if err != nil {
		return false, err
	}
	rows, err := transactionReads(response.Responses, 2)
	if err != nil {
		return false, domain.ErrOpenWrtBlockReceipt
	}
	if rows[0] != nil {
		if !durableAuthRecord(rows[0], maxRoutedReceipt) || !immutableKV(rows[0]) || !bytes.Equal(rows[0].Value, raw) {
			return false, domain.ErrOpenWrtBlockReceipt
		}
		var latest domain.SignedOpenWrtBlockInstallation
		if !durableAuthRecord(rows[1], maxRoutedReceipt) || decode(rows[1].Value, &latest) != nil ||
			!validOpenWrtBlockReceipt(latest, s.writer.head, installation.Scope()) ||
			latest.Installation.Permit.ReleaseResourceID != p.ReleaseResourceID || latest.Installation.Permit.LeaseID != p.LeaseID ||
			latest.Installation.Permit.TargetRevision < p.TargetRevision {
			return false, domain.ErrOpenWrtBlockReceipt
		}
		if latest.Installation.Permit.TargetRevision == p.TargetRevision && !sameDurableAssignment(rows[1], rows[0]) ||
			latest.Installation.Permit.TargetRevision > p.TargetRevision && rows[0].ModRevision >= rows[1].ModRevision {
			return false, domain.ErrOpenWrtBlockReceipt
		}
		latestHistory, _ := openWrtBlockReceiptKeys(s.root, installation.Scope(), latest.Installation.Permit.OperationID)
		reply, err := s.txn(ctx).If(recordCondition(watermark, rows[1]), recordCondition(history, rows[0])).Then(clientv3.OpGet(latestHistory)).Commit()
		if err != nil || !reply.Succeeded {
			return err == nil, err
		}
		proof, err := transactionReads(reply.Responses, 1)
		if err != nil || !sameDurableAssignment(rows[1], proof[0]) {
			return false, domain.ErrOpenWrtBlockReceipt
		}
		return false, nil
	}
	if (rows[1] == nil) != (p.PreviousRevision == 0) {
		return false, domain.ErrOpenWrtBlockReceipt
	}
	assignment, err := s.txn(ctx).Then(clientv3.OpGet(key), clientv3.OpGet(operation)).Commit()
	if err != nil {
		return false, err
	}
	permit, err := readBlockPermit(assignment, key, p.TenantID, p.NodeID, p.NamespaceID, p.OperationID)
	if err != nil || permit != p {
		return false, domain.ErrOpenWrtBlockReceipt
	}
	claimed, err := transactionReads(assignment.Responses, 2)
	if err != nil {
		return false, domain.ErrOpenWrtBlockReceipt
	}
	artifact, err := s.readOpenWrtBlockAssignment(ctx, key, operation, p, claimed[0], claimed[1])
	if err != nil || installation.DefinitionsDigest != digestBytes(compiler.RenderOpenWrtFW4Block(artifact.program)) ||
		!validBlockPermit(p, s.writer.epoch, time.Now()) {
		return false, domain.ErrOpenWrtBlockReceipt
	}
	conditions := append(artifact.conditions, recordCondition(history, nil), recordCondition(watermark, nil))
	if p.PreviousRevision != 0 {
		priorConditions, _, err := s.pinOpenWrtPredecessor(ctx, p, artifact.program)
		if err != nil {
			return false, err
		}
		conditions = append(append(artifact.conditions, recordCondition(history, nil)), priorConditions...)
	}
	confirmed, err := s.txn(ctx).If(conditions...).Then(clientv3.OpPut(history, string(raw)), clientv3.OpPut(watermark, string(raw))).Commit()
	return err == nil && !confirmed.Succeeded, err
}

func (s *Store) openWrtBlockWorkReadback(node *domain.RoutedNodeStatus, work workRecord, desired uint64,
	scope domain.NodeRecoveryScope, watermark *mvccpb.KeyValue,
) string {
	if watermark == nil {
		return ""
	}
	node.Phase = domain.RoutedInstallUnknown
	var proof domain.SignedOpenWrtBlockInstallation
	if !durableAuthRecord(watermark, maxRoutedReceipt) || decode(watermark.Value, &proof) != nil ||
		!validOpenWrtBlockReceipt(proof, s.writer.head, scope) {
		return ""
	}
	p := proof.Installation.Permit
	if p.ReleaseResourceID != work.ResourceID || p.TargetRevision > desired ||
		p.TargetRevision == work.Revision && (p.ReleaseWorkID != work.WorkID || p.PlanHash != work.PlanHash || p.ArtifactDigest != work.ArtifactDigest) {
		return ""
	}
	i := proof.Installation
	node.ConfirmedRevision = p.TargetRevision
	node.ObservedDigest = digestBytes([]byte("switchyard.openwrt-fw4-readback.v1\x00" + i.ActiveChainDigest + i.DefinitionsDigest + i.ManagementDigest))
	switch {
	case p.TargetRevision == work.Revision:
		node.Phase = domain.RoutedInstallConfirmed
	case p.TargetRevision > work.Revision:
		node.Phase = domain.RoutedInstallSuperseded
	default:
		node.Phase = domain.RoutedInstallAwaiting
	}
	history, _ := openWrtBlockReceiptKeys(s.root, scope, p.OperationID)
	return history
}

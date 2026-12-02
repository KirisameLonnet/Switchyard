package etcd

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type nodeRetirementRecord struct {
	Scope       domain.NodeRecoveryScope `json:"scope"`
	ActorID     string                   `json:"actorId"`
	OperationID string                   `json:"operationId"`
	PlanDigest  string                   `json:"planDigest"`
	RetiredAt   string                   `json:"retiredAt"`
}

type nodeRetirementState struct {
	preview    domain.NodeRetirementPreview
	enrollment domain.NodeEnrollment
	record     *mvccpb.KeyValue
	receipt    *mvccpb.KeyValue
	checks     []clientv3.Cmp
}

func nodeRetirementKey(root string, scope domain.NodeRecoveryScope, actor, operation string) string {
	return root + "/tenants/" + component(scope.TenantID) + "/inventory/node-retirements/" + component(scope.NodeID) + "/" +
		component(scope.NamespaceID) + "/" + component(actor) + "/" + component(operation)
}

func (s *Store) PreviewNodeRetirement(ctx context.Context, scope domain.NodeRecoveryScope, actor string, fence domain.AuthFencePreconditions) (domain.NodeRetirementPreview, error) {
	state, err := s.readNodeRetirement(ctx, scope, actor, fence, "")
	return state.preview, err
}

func (s *Store) RetireNode(ctx context.Context, request domain.NodeRetirementRequest, actor string, fence domain.AuthFencePreconditions) error {
	if !request.Valid() || s == nil {
		return controller.ErrInvalidRequest
	}
	scope := request.Scope
	key := nodeRetirementKey(s.root, scope, actor, request.OperationID)
	for range 3 {
		state, err := s.readNodeRetirement(ctx, scope, actor, fence, key)
		if err != nil {
			return err
		}
		if state.receipt != nil {
			var prior nodeRetirementRecord
			if !durableAuthRecord(state.receipt, maxNodeEnrollmentRecord) || !immutableKV(state.receipt) ||
				decode(state.receipt.Value, &prior) != nil || prior.Scope != scope || prior.ActorID != actor || prior.OperationID != request.OperationID ||
				!validDigest(prior.PlanDigest) || state.record == nil || state.receipt.CreateRevision != state.record.ModRevision || !state.enrollment.Disabled {
				return controller.ErrOutcomeUnknown
			}
			retiredAt, err := time.Parse(time.RFC3339Nano, prior.RetiredAt)
			if err != nil || retiredAt.IsZero() || retiredAt.UTC().Format(time.RFC3339Nano) != prior.RetiredAt {
				return controller.ErrOutcomeUnknown
			}
			if prior.PlanDigest != request.PlanDigest {
				return domain.ErrNodeRetirementChanged
			}
			return nil
		}
		if len(state.preview.Blockers) != 0 {
			return domain.ErrNodeRetirementBlocked
		}
		if state.preview.PlanDigest == "" || state.preview.PlanDigest != request.PlanDigest {
			return domain.ErrNodeRetirementChanged
		}
		state.enrollment.Disabled = true
		if !state.enrollment.Valid() {
			return controller.ErrOutcomeUnknown
		}
		encoded, _ := json.Marshal(state.enrollment)
		receipt, _ := json.Marshal(nodeRetirementRecord{Scope: scope, ActorID: actor, OperationID: request.OperationID,
			PlanDigest: request.PlanDigest, RetiredAt: time.Now().UTC().Format(time.RFC3339Nano)})
		result, err := s.txn(ctx).If(state.checks...).Then(
			clientv3.OpPut(nodeEnrollmentKey(s.root, scope.TenantID, state.enrollment.ID), string(encoded)), clientv3.OpPut(key, string(receipt)),
		).Commit()
		if err != nil || result == nil {
			return controller.ErrOutcomeUnknown
		}
		if result.Succeeded {
			return nil
		}
	}
	return domain.ErrNodeRetirementChanged
}

func (s *Store) readNodeRetirement(ctx context.Context, target domain.NodeRecoveryScope, actor string, fence domain.AuthFencePreconditions, receiptKey string) (nodeRetirementState, error) {
	var out nodeRetirementState
	if ctx == nil || !domain.ValidNodeRetirementScope(target) {
		return out, controller.ErrInvalidRequest
	}
	scope, keys, checks, err := s.nodeEnrollmentAuthorization(fence, target.TenantID, actor)
	if err != nil {
		return out, err
	}
	out = nodeRetirementState{preview: domain.NodeRetirementPreview{Scope: target}, checks: checks}
	block := func(reason string) (nodeRetirementState, error) {
		out.preview.Blockers = []domain.NodeRetirementBlocker{{Reason: reason, Count: 1}}
		return out, nil
	}
	managedOutOfBand := func(signer domain.NodeRecoverySigner) bool { return signer.Scope == target }
	if slices.ContainsFunc(s.writer.head.RecoverySigners, managedOutOfBand) || slices.ContainsFunc(s.writer.head.RoutedSigners, managedOutOfBand) {
		if _, err := s.readAuthorizedWorkRanges(ctx, scope, keys, nil, nil); err != nil {
			return out, err
		}
		return block("operator-managed")
	}
	id, found := strings.CutPrefix(target.NodeID, "node-")
	if !found || !domain.ValidNodeEnrollmentID(id) {
		return out, domain.ErrNodeRetirementNotFound
	}
	enrollmentKey := nodeEnrollmentKey(s.root, target.TenantID, id)
	reads := []clientv3.Op{clientv3.OpGet(enrollmentKey)}
	if receiptKey != "" {
		reads = append(reads, clientv3.OpGet(receiptKey))
	}
	rows, err := s.readAuthorizedWorkRanges(ctx, scope, keys, nil, reads)
	if err != nil {
		return out, err
	}
	out.record = oneWorkListRow(rows[0])
	if out.record == nil {
		return out, domain.ErrNodeRetirementNotFound
	}
	out.enrollment, err = decodeNodeEnrollment(out.record, target.TenantID, id)
	if err != nil {
		return out, err
	}
	if out.enrollment.Scope != target {
		return out, domain.ErrNodeRetirementNotFound
	}
	if receiptKey != "" {
		out.receipt = oneWorkListRow(rows[1])
		out.checks = append(out.checks, recordCondition(receiptKey, out.receipt))
		if out.receipt != nil {
			return out, nil
		}
	}
	if out.enrollment.Disabled {
		return block("already-disabled")
	}
	if out.enrollment.Authority != s.IdentityAuthority() {
		return block("authority-changed")
	}
	if out.enrollment.CurrentCertificate == nil {
		return block("not-enrolled")
	}
	currentCertificate := out.enrollment.CurrentCertificate
	cert, err := x509.ParseCertificate(currentCertificate.DER)
	if err != nil || cert.IsCA || cert.Subject.CommonName != target.NodeID || !cert.NotAfter.Equal(currentCertificate.ExpiresAt) {
		return block("references-unverified")
	}
	certificateIndex := nodeCertificateKey(s.root, currentCertificate.SHA256())
	rows, err = s.readAuthorizedWorkRanges(ctx, scope, keys, nil, []clientv3.Op{clientv3.OpGet(certificateIndex)})
	if err != nil {
		return out, err
	}
	indexRow := oneWorkListRow(rows[0])
	var index nodeCertificateIndex
	if !durableAuthRecord(indexRow, 4096) || !immutableKV(indexRow) || decode(indexRow.Value, &index) != nil || index.TenantID != target.TenantID || index.EnrollmentID != id {
		return block("references-unverified")
	}
	blockers, guards, err := s.nodeRetirementReferences(ctx, target, scope, keys)
	if err != nil {
		return out, err
	}
	out.preview.Blockers = blockers
	if len(blockers) == 0 {
		pin, _ := json.Marshal(struct {
			Scope      domain.NodeRecoveryScope
			Actor      string
			Enrollment string
			Fence      domain.AuthFencePreconditions
		}{target, actor, digestBytes(out.record.Value), fence})
		out.preview.PlanDigest = digestBytes(append([]byte("switchyard.node-retirement.v1\x00"), pin...))
		out.checks = append(out.checks, recordCondition(enrollmentKey, out.record), recordCondition(certificateIndex, indexRow))
		out.checks = append(out.checks, guards...)
	}
	return out, nil
}

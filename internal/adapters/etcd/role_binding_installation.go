package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"strings"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

const maxBindingAssignment = 768 << 10

type RoleBindingAssignment = domain.RoleBindingAssignment

func bindingInstallationKeys(root string, p domain.RoleBindingPlanPermit) (current, operation, receipt, confirmed string) {
	base := root + "/tenants/" + component(p.TenantID) + "/nodes/" + component(p.NodeID) + "/namespaces/" + component(p.NamespaceID) + "/role-bindings/" + component(p.ResourceID)
	return base + "/current", base + "/operations/" + component(p.OperationID), base + "/receipts/" + component(p.OperationID), base + "/confirmed"
}

func bindingOperationPrefix(root string, p domain.RoleBindingPlanPermit) string {
	current, _, _, _ := bindingInstallationKeys(root, p)
	return strings.TrimSuffix(current, "/current") + "/operations/"
}

func currentBindingPermit(p domain.RoleBindingPlanPermit, h WriterHead) bool {
	expiry, err := time.Parse(time.RFC3339, p.ExpiresAt)
	now := time.Now()
	return p.Valid() && err == nil && expiry.After(now) && expiry.Sub(now) <= maxBlockPermitLife &&
		h.State == "active" && p.AuthorityEpoch == h.Epoch && p.AuthorityGeneration == h.Generation
}

func decodeBindingAssignment(kv *mvccpb.KeyValue) (RoleBindingAssignment, bool) {
	var a RoleBindingAssignment
	if !durableAuthRecord(kv, maxBindingAssignment) || decode(kv.Value, &a) != nil || !a.Permit.Valid() || digestBytes(a.Artifact) != a.Permit.ArtifactDigest {
		return RoleBindingAssignment{}, false
	}
	raw, err := json.Marshal(a)
	if err != nil || !bytes.Equal(raw, kv.Value) {
		return RoleBindingAssignment{}, false
	}
	return a, true
}

func bindingArtifact(a RoleBindingAssignment) (compiler.RoleBindingCompilation, error) {
	p := a.Permit
	r, err := compiler.VerifyRoleBindingRelease(a.Artifact, p.TenantID, p.ResourceID, p.PlanHash)
	if err != nil || r.IR.Revision != p.TargetRevision || r.IR.InputGeneration != p.InputGeneration ||
		r.IR.Assignment.Interface.Scope.NodeRecoveryScope != p.RecoveryScope() {
		return compiler.RoleBindingCompilation{}, domain.ErrRoleBindingInstallation
	}
	return r, nil
}

// pinBindingInstallation verifies the exact current published intent, complete
// immutable provenance, frozen inputs and current native identity/ownership.
// The node uses its scoped assignment bytes instead of object-store access.
func (s *Store) pinBindingInstallation(ctx context.Context, a RoleBindingAssignment) ([]clientv3.Cmp, error) {
	p := a.Permit
	plan, err := bindingArtifact(a)
	if err != nil {
		return nil, err
	}
	keys := keysFor(s.root, controller.AtomicCommit{TenantID: p.TenantID, ResourceID: p.ResourceID}, p.TargetRevision, p.WorkID)
	input := inputsKey(keys)
	names := append([]string{keys.current}, historyKeys(keys)...)
	names = append(names, input, inputFenceKey(input))
	reply, err := s.txn(ctx).Then(routedDependencyReads(names)...).Commit()
	if err != nil {
		return nil, err
	}
	rows, err := transactionReads(reply.Responses, len(names))
	if err != nil || !durableAuthRecord(rows[0], 8<<10) {
		return nil, domain.ErrRoleBindingInstallation
	}
	current, err := readCurrent(rows[0])
	if err != nil || current.Revision != p.TargetRevision || current.WorkID != p.WorkID ||
		verifyHistory(rows[1:5], p.TenantID, p.ResourceID, p.TargetRevision, p.WorkID, current.Digest, "") != nil || rows[0].ModRevision != rows[4].CreateRevision {
		return nil, domain.ErrRoleBindingInstallation
	}
	publication, ok := readPublication(rows[4], p.TenantID, p.ResourceID, p.WorkID, p.TargetRevision, p.PlanHash, p.ArtifactDigest)
	if !ok || publication.InputGeneration != p.InputGeneration {
		return nil, domain.ErrRoleBindingInstallation
	}
	inputs, err := decodeCompilationInputs(rows[5], p.TenantID, p.ResourceID)
	raw, _ := json.Marshal(inputs)
	if err != nil || inputs.Generation != p.InputGeneration || digestBytes(raw) != plan.IR.CompilationInputsSHA256 ||
		!durableAuthRecord(rows[6], 128) || string(rows[6].Value) != inputFenceValue(inputs.Generation, rows[5].Value) {
		return nil, domain.ErrRoleBindingInstallation
	}
	conditions, err := s.pinCompilationInputs(ctx, input, rows[5], p.InputGeneration, nil)
	if err != nil {
		return nil, err
	}
	// Passing the same input as predecessor requires existing owner records;
	// installation is never allowed to create missing ownership implicitly.
	facts, err := s.pinRoleBindingFacts(ctx, inputs, inputs, !plan.IR.Binding.Managed)
	if err != nil || len(facts.writes) != 0 {
		return nil, domain.ErrRoleBindingInstallation
	}
	conditions = append(conditions, facts.conditions...)
	for i, key := range names {
		conditions = append(conditions, recordCondition(key, rows[i]))
	}
	return conditions, nil
}

func verifiedBindingReceipt(kv *mvccpb.KeyValue, h WriterHead, p domain.RoleBindingPlanPermit) (domain.SignedRoleBindingInstallation, bool) {
	var r domain.SignedRoleBindingInstallation
	signer, ok := h.routedSigner(p.RecoveryScope())
	if !ok || !durableAuthRecord(kv, maxRoutedReceipt) || decode(kv.Value, &r) != nil || r.Installation.Permit != p || r.Verify(h.AuthorityID, signer) != nil {
		return domain.SignedRoleBindingInstallation{}, false
	}
	raw, _ := json.Marshal(r)
	return r, bytes.Equal(raw, kv.Value)
}

func (s *Store) pinBindingReceiptHistory(ctx context.Context, proof domain.SignedRoleBindingInstallation, watermark *mvccpb.KeyValue) ([]clientv3.Cmp, error) {
	p := proof.Installation.Permit
	verified, ok := verifiedBindingReceipt(watermark, s.writer.head, p)
	if !ok || verified != proof {
		return nil, domain.ErrRoleBindingInstallation
	}
	_, operation, receipt, _ := bindingInstallationKeys(s.root, p)
	view, err := s.txn(ctx).Then(clientv3.OpGet(operation), clientv3.OpGet(receipt)).Commit()
	if err != nil {
		return nil, err
	}
	rows, err := transactionReads(view.Responses, 2)
	if err != nil {
		return nil, err
	}
	a, ok := decodeBindingAssignment(rows[0])
	if !ok || !immutableKV(rows[0]) || a.Permit != p || !immutableKV(rows[1]) || !durableAuthRecord(rows[1], maxRoutedReceipt) ||
		rows[1].CreateRevision <= rows[0].CreateRevision || rows[1].ModRevision != watermark.ModRevision || !bytes.Equal(rows[1].Value, watermark.Value) {
		return nil, domain.ErrRoleBindingInstallation
	}
	if _, err := bindingArtifact(a); err != nil {
		return nil, err
	}
	return []clientv3.Cmp{recordCondition(operation, rows[0]), recordCondition(receipt, rows[1])}, nil
}

// IssueRoleBindingPlan is an explicit operator action. It does not infer a
// predecessor from a published revision: the prior native receipt is required.
func (s *Store) IssueRoleBindingPlan(ctx context.Context, p domain.RoleBindingPlanPermit) error {
	if s == nil || s.writer == nil || ctx == nil || !p.Valid() || p.AuthorityEpoch != s.writer.head.Epoch || p.AuthorityGeneration != s.writer.head.Generation {
		return domain.ErrRoleBindingInstallation
	}
	currentKey, opKey, _, watermarkKey := bindingInstallationKeys(s.root, p)
	reply, err := s.txn(ctx).Then(clientv3.OpGet(currentKey), clientv3.OpGet(opKey), clientv3.OpGet(watermarkKey)).Commit()
	if err != nil {
		return err
	}
	rows, err := transactionReads(reply.Responses, 3)
	if err != nil {
		return err
	}
	if rows[1] != nil {
		old, ok := decodeBindingAssignment(rows[1])
		if !ok || !immutableKV(rows[1]) || old.Permit != p {
			return domain.ErrRoleBindingInstallation
		}
		return nil // historical issuance only; not a current execution grant
	}
	if !currentBindingPermit(p, s.writer.head) {
		return domain.ErrRoleBindingInstallation
	}
	keys := keysFor(s.root, controller.AtomicCommit{TenantID: p.TenantID, ResourceID: p.ResourceID}, p.TargetRevision, p.WorkID)
	publication, err := s.pinRoutedRelease(ctx, keys, p.TargetRevision, p.InputGeneration, p.TenantID, p.ResourceID, p.WorkID, p.PlanHash, p.ArtifactDigest)
	if err != nil {
		return domain.ErrRoleBindingInstallation
	}
	a := RoleBindingAssignment{Permit: p, Artifact: publication.raw}
	plan, err := bindingArtifact(a)
	if err != nil {
		return err
	}
	conditions := []clientv3.Cmp{recordCondition(currentKey, rows[0]), recordCondition(opKey, nil), recordCondition(watermarkKey, rows[2])}
	if rows[0] == nil {
		if rows[2] != nil || p.ExpectedCurrentRevision != 0 || p.NodeFence != 1 {
			return domain.ErrRoleBindingInstallation
		}
		conditions = append(conditions, clientv3.Compare(clientv3.Version(bindingOperationPrefix(s.root, p)), "=", 0).WithPrefix())
	} else {
		old, ok := decodeBindingAssignment(rows[0])
		if !ok || old.Permit.AuthorityEpoch != p.AuthorityEpoch || old.Permit.AuthorityGeneration != p.AuthorityGeneration ||
			old.Permit.NodeFence == math.MaxUint64 || p.NodeFence != old.Permit.NodeFence+1 {
			return domain.ErrRoleBindingInstallation
		}
		if old.Permit.MatchesTarget(p) {
			// An unconfirmed attempt may be renewed without inventing an
			// installation predecessor or changing the frozen native program.
			// A confirmed attempt is never automatically replaced.
			_, oldOp, _, _ := bindingInstallationKeys(s.root, old.Permit)
			proof, err := s.txn(ctx).Then(clientv3.OpGet(oldOp)).Commit()
			if err != nil {
				return err
			}
			prior, err := transactionReads(proof.Responses, 1)
			if err != nil || !sameDurableAssignment(rows[0], prior[0]) ||
				old.Predecessor == nil && rows[2] != nil || old.Predecessor != nil && (rows[2] == nil || digestBytes(rows[2].Value) != p.PreviousReceiptSHA256) {
				return domain.ErrRoleBindingInstallation
			}
			a.Predecessor = old.Predecessor
			conditions = append(conditions, recordCondition(oldOp, prior[0]))
			if old.Predecessor != nil {
				history, err := s.pinBindingReceiptHistory(ctx, *old.Predecessor, rows[2])
				if err != nil {
					return err
				}
				conditions = append(conditions, history...)
			}
		} else {
			if p.ExpectedCurrentRevision != old.Permit.TargetRevision {
				return domain.ErrRoleBindingInstallation
			}
			previous, ok := verifiedBindingReceipt(rows[2], s.writer.head, old.Permit)
			if !ok || digestBytes(rows[2].Value) != p.PreviousReceiptSHA256 || previous.Installation.ObservedDigest != plan.NativePlans[0].Program.ExpectedBaseDigest {
				return domain.ErrRoleBindingInstallation
			}
			_, oldOp, oldReceipt, _ := bindingInstallationKeys(s.root, old.Permit)
			proof, err := s.txn(ctx).Then(clientv3.OpGet(oldOp), clientv3.OpGet(oldReceipt)).Commit()
			if err != nil {
				return err
			}
			prior, err := transactionReads(proof.Responses, 2)
			if err != nil || !sameDurableAssignment(rows[0], prior[0]) || !immutableKV(prior[1]) || !bytes.Equal(prior[1].Value, rows[2].Value) || prior[1].CreateRevision != rows[2].ModRevision {
				return domain.ErrRoleBindingInstallation
			}
			conditions = append(conditions, recordCondition(oldOp, prior[0]), recordCondition(oldReceipt, prior[1]))
			a.Predecessor = &previous
		}
	}
	if _, ok := s.writer.head.routedSigner(p.RecoveryScope()); !ok {
		return domain.ErrRoleBindingInstallation
	}
	pins, err := s.pinBindingInstallation(ctx, a)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(a)
	if err != nil || len(raw) > maxBindingAssignment || !currentBindingPermit(p, s.writer.head) {
		return domain.ErrRoleBindingInstallation
	}
	conditions = append(conditions, pins...)
	committed, err := s.txn(ctx).If(conditions...).Then(clientv3.OpPut(currentKey, string(raw)), clientv3.OpPut(opKey, string(raw))).Commit()
	if err != nil {
		return err
	}
	if !committed.Succeeded {
		return domain.ErrRoleBindingInstallation
	}
	return nil
}

func (a *NodeBlockAuthority) ReadRoleBindingPlan(ctx context.Context, intent *clientv3.Client, root string, p domain.RoleBindingPlanPermit) (RoleBindingAssignment, error) {
	var empty RoleBindingAssignment
	if a == nil || a.fence == nil || ctx == nil || intent == nil || root == "" || !currentBindingPermit(p, a.fence.head) {
		return empty, domain.ErrRoleBindingInstallation
	}
	s := Store{client: intent, root: root, writer: a.fence}
	current, operation, _, _ := bindingInstallationKeys(root, p)
	reply, err := s.txn(ctx).Then(clientv3.OpGet(current), clientv3.OpGet(operation)).Commit()
	if err != nil {
		return empty, err
	}
	rows, err := transactionReads(reply.Responses, 2)
	if err != nil || !sameDurableAssignment(rows[0], rows[1]) {
		return empty, domain.ErrRoleBindingInstallation
	}
	assigned, ok := decodeBindingAssignment(rows[1])
	if !ok || assigned.Permit != p {
		return empty, domain.ErrRoleBindingInstallation
	}
	conditions, err := s.pinBindingInstallation(ctx, assigned)
	if err != nil {
		return empty, err
	}
	conditions = append(conditions, recordCondition(current, rows[0]), recordCondition(operation, rows[1]))
	final, err := s.txn(ctx).If(conditions...).Then(clientv3.OpGet(current)).Commit()
	if err != nil {
		return empty, err
	}
	if !final.Succeeded || !currentBindingPermit(p, a.fence.head) {
		return empty, domain.ErrRoleBindingInstallation
	}
	return assigned, nil
}

// RecordRoleBindingInstallation accepts a late signed first result after a
// newer intent was published. It confirms only this native revision and never
// advertises that the newer target is installed. Exact historical replay is
// read-only; a new result must match the current scoped assignment.
func (s *Store) RecordRoleBindingInstallation(ctx context.Context, r domain.SignedRoleBindingInstallation) error {
	if s == nil || s.writer == nil || ctx == nil {
		return ErrWriterClosed
	}
	p := r.Installation.Permit
	signer, ok := s.writer.head.routedSigner(p.RecoveryScope())
	if !ok || !p.Valid() || p.AuthorityEpoch != s.writer.head.Epoch || p.AuthorityGeneration != s.writer.head.Generation || r.Verify(s.writer.head.AuthorityID, signer) != nil {
		return domain.ErrRoleBindingInstallation
	}
	raw, err := json.Marshal(r)
	if err != nil || len(raw) > maxRoutedReceipt {
		return domain.ErrRoleBindingInstallation
	}
	current, operation, receipt, watermark := bindingInstallationKeys(s.root, p)
	for range 2 {
		reply, err := s.txn(ctx).Then(clientv3.OpGet(current), clientv3.OpGet(operation), clientv3.OpGet(receipt), clientv3.OpGet(watermark)).Commit()
		if err != nil {
			return err
		}
		rows, err := transactionReads(reply.Responses, 4)
		if err != nil {
			return err
		}
		a, ok := decodeBindingAssignment(rows[1])
		if !ok || !immutableKV(rows[1]) || a.Permit != p {
			return domain.ErrRoleBindingInstallation
		}
		if rows[2] != nil {
			if !immutableKV(rows[2]) || !durableAuthRecord(rows[2], maxRoutedReceipt) || rows[2].CreateRevision <= rows[1].CreateRevision || !bytes.Equal(rows[2].Value, raw) {
				return domain.ErrRoleBindingInstallation
			}
			return nil
		}
		if !sameDurableAssignment(rows[0], rows[1]) || !currentBindingPermit(p, s.writer.head) {
			return domain.ErrRoleBindingInstallation
		}
		if a.Predecessor == nil && rows[3] != nil || a.Predecessor != nil && (rows[3] == nil || digestBytes(rows[3].Value) != p.PreviousReceiptSHA256) {
			return domain.ErrRoleBindingInstallation
		}
		if _, err := bindingArtifact(a); err != nil {
			return err
		}
		conditions := []clientv3.Cmp{recordCondition(current, rows[0]), recordCondition(operation, rows[1]), recordCondition(receipt, nil), recordCondition(watermark, rows[3])}
		committed, err := s.txn(ctx).If(conditions...).Then(clientv3.OpPut(receipt, string(raw)), clientv3.OpPut(watermark, string(raw))).Commit()
		if err != nil {
			return err
		}
		if committed.Succeeded {
			return nil
		}
	}
	return domain.ErrRoleBindingInstallation
}

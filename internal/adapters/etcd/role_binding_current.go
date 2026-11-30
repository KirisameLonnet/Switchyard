package etcd

import (
	"bytes"
	"context"

	clientv3 "go.etcd.io/etcd/client/v3"
	"switchyard/internal/domain"
)

// CurrentRoleBinding discovers the last durable assignment and its exact
// historical acknowledgement. This does not grant native execution, prove
// current input freshness, or claim that the latest intent is installed.
func (s *Store) CurrentRoleBinding(ctx context.Context, scope domain.NodeRecoveryScope, resource string) (domain.RoleBindingCurrent, error) {
	var empty domain.RoleBindingCurrent
	if s == nil || s.writer == nil || ctx == nil || !domain.IsRoleBindingResourceID(resource) {
		return empty, domain.ErrRoleBindingInstallation
	}
	if _, ok := s.writer.head.routedSigner(scope); !ok {
		return empty, domain.ErrRoleBindingInstallation
	}
	p := domain.RoleBindingPlanPermit{TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, ResourceID: resource}
	current, _, _, confirmed := bindingInstallationKeys(s.root, p)
	reply, err := s.txn(ctx).Then(clientv3.OpGet(current), clientv3.OpGet(confirmed)).Commit()
	if err != nil {
		return empty, err
	}
	rows, err := transactionReads(reply.Responses, 2)
	if err != nil {
		return empty, err
	}
	if rows[0] == nil {
		if rows[1] != nil {
			return empty, domain.ErrRoleBindingInstallation
		}
		checked, err := s.txn(ctx).If(recordCondition(current, nil), recordCondition(confirmed, nil), clientv3.Compare(clientv3.Version(bindingOperationPrefix(s.root, p)), "=", 0).WithPrefix()).Then(clientv3.OpGet(current)).Commit()
		if err != nil {
			return empty, err
		}
		if !checked.Succeeded {
			return empty, domain.ErrRoleBindingInstallation
		}
		return empty, domain.ErrRoleBindingNotIssued
	}
	a, ok := decodeBindingAssignment(rows[0])
	p = a.Permit
	if !ok || p.ResourceID != resource || p.RecoveryScope() != scope || p.AuthorityEpoch != s.writer.head.Epoch || p.AuthorityGeneration != s.writer.head.Generation {
		return empty, domain.ErrRoleBindingInstallation
	}
	if _, err := bindingArtifact(a); err != nil {
		return empty, err
	}
	_, operation, receipt, _ := bindingInstallationKeys(s.root, p)
	guards := []clientv3.Cmp{recordCondition(current, rows[0]), recordCondition(confirmed, rows[1])}
	proof, err := s.txn(ctx).If(guards...).Then(clientv3.OpGet(operation), clientv3.OpGet(receipt)).Commit()
	if err != nil {
		return empty, err
	}
	if !proof.Succeeded {
		return empty, domain.ErrRoleBindingInstallation
	}
	known, err := transactionReads(proof.Responses, 2)
	if err != nil || !sameDurableAssignment(rows[0], known[0]) {
		return empty, domain.ErrRoleBindingInstallation
	}
	recorded := known[1] != nil
	if recorded {
		if _, ok := verifiedBindingReceipt(known[1], s.writer.head, p); !ok || !immutableKV(known[1]) || known[1].CreateRevision <= known[0].CreateRevision ||
			!durableAuthRecord(rows[1], maxRoutedReceipt) || !bytes.Equal(rows[1].Value, known[1].Value) || rows[1].ModRevision != known[1].CreateRevision {
			return empty, domain.ErrRoleBindingInstallation
		}
	} else if a.Predecessor == nil {
		if rows[1] != nil || p.ExpectedCurrentRevision != 0 {
			return empty, domain.ErrRoleBindingInstallation
		}
	} else {
		old := a.Predecessor.Installation.Permit
		signed, ok := verifiedBindingReceipt(rows[1], s.writer.head, old)
		if !ok || signed != *a.Predecessor || digestBytes(rows[1].Value) != p.PreviousReceiptSHA256 || old.ResourceID != resource || old.TargetRevision != p.ExpectedCurrentRevision || old.NodeFence >= p.NodeFence {
			return empty, domain.ErrRoleBindingInstallation
		}
		history, err := s.pinBindingReceiptHistory(ctx, signed, rows[1])
		if err != nil {
			return empty, err
		}
		guards = append(guards, history...)
	}
	guards = append(guards, recordCondition(operation, known[0]), recordCondition(receipt, known[1]))
	final, err := s.txn(ctx).If(guards...).Then(clientv3.OpGet(current)).Commit()
	if err != nil {
		return empty, err
	}
	if !final.Succeeded {
		return empty, domain.ErrRoleBindingInstallation
	}
	return domain.RoleBindingCurrent{Permit: p, Recorded: recorded}, nil
}

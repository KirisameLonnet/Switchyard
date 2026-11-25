package etcd

import (
	"context"
	"errors"
	"reflect"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

var ErrRoutedDependency = errors.New("routed prerequisite is not currently confirmed")

type routedDependency struct {
	Scope    compiler.LinuxHostScope `json:"scope"`
	Revision int64                   `json:"revision"`
	Digest   string                  `json:"receiptSha256"`
}

func routedReadyKey(root, tenant, node, namespace string) string {
	return root + "/tenants/" + component(tenant) + "/nodes/" + component(node) +
		"/namespaces/" + component(namespace) + "/routed-ready"
}

func validRoutedDependencies(scopes []compiler.LinuxHostScope, dependencies []routedDependency) bool {
	if len(scopes) != len(dependencies) {
		return false
	}
	for i, dependency := range dependencies {
		if dependency.Scope != scopes[i] || dependency.Revision <= 0 || !validDigest(dependency.Digest) {
			return false
		}
	}
	return true
}

func routedDependencyConditions(root, tenant string, prerequisites []routedDependency) []clientv3.Cmp {
	var conditions []clientv3.Cmp
	for _, prerequisite := range prerequisites {
		scope := prerequisite.Scope
		key := routedReadyKey(root, tenant, scope.NodeID, scope.NamespaceID)
		conditions = append(conditions, clientv3.Compare(clientv3.ModRevision(key), "=", prerequisite.Revision),
			clientv3.Compare(clientv3.Value(key), "=", prerequisite.Digest), clientv3.Compare(clientv3.LeaseValue(key), "=", 0))
	}
	return conditions
}

// pinRoutedDependencies verifies the exact durable receipt, native watermark,
// and current authorization of each remote scope. A node reads the much
// smaller ready key through its narrow ACL, while the issuer compares the
// underlying history and assignment in addition to that key.
func (s *Store) pinRoutedDependencies(ctx context.Context, permit domain.RoutedPlanPermit, scopes []compiler.LinuxHostScope,
) ([]routedDependency, []clientv3.Cmp, error) {
	if len(scopes) == 0 {
		return nil, nil, nil
	}
	pending := errors.Join(ErrRoutedPermit, ErrRoutedDependency)
	names := make([]string, 0, len(scopes)*3)
	for _, scope := range scopes {
		remote := domain.RoutedPlanPermit{TenantID: permit.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID}
		assignment, _ := routedKeys(s.root, remote.TenantID, remote.NodeID, remote.NamespaceID, "")
		_, watermark := routedReceiptKeys(s.root, remote)
		names = append(names, assignment, watermark, routedReadyKey(s.root, remote.TenantID, remote.NodeID, remote.NamespaceID))
	}
	reply, err := s.txn(ctx).Then(routedDependencyReads(names)...).Commit()
	if err != nil || !reply.Succeeded {
		return nil, nil, pending
	}
	rows, err := transactionReads(reply.Responses, len(names))
	if err != nil {
		return nil, nil, pending
	}
	dependencies := make([]routedDependency, 0, len(scopes))
	var conditions []clientv3.Cmp
	receipts := make([]string, 0, len(scopes))
	for i, scope := range scopes {
		assignment, watermark, gate := rows[i*3], rows[i*3+1], rows[i*3+2]
		pinned, valid := decodeRoutedRecord(assignment, permit.TenantID, scope.NodeID, scope.NamespaceID)
		if !valid || !durableAuthRecord(watermark, maxRoutedReceipt) || !durableAuthRecord(gate, 64) ||
			watermark.ModRevision != gate.ModRevision || watermark.ModRevision <= assignment.ModRevision {
			return nil, nil, pending
		}
		p := pinned.Permit
		if p.AuthorityGeneration != permit.AuthorityGeneration || p.AuthorityEpoch != permit.AuthorityEpoch ||
			p.ReleaseResourceID != permit.ReleaseResourceID || p.ReleaseWorkID != permit.ReleaseWorkID ||
			p.TargetRevision != permit.TargetRevision || p.InputGeneration != permit.InputGeneration ||
			p.PlanHash != permit.PlanHash || p.ArtifactDigest != permit.ArtifactDigest {
			return nil, nil, pending
		}
		signer, found := s.writer.head.routedSigner(p.RecoveryScope())
		var proof domain.SignedRoutedInstallation
		if !found || decode(watermark.Value, &proof) != nil || !reflect.DeepEqual(proof.Installation.Permit, p) ||
			proof.Verify(s.writer.head.AuthorityID, signer) != nil || string(gate.Value) != digestBytes(watermark.Value) {
			return nil, nil, pending
		}
		dependencies = append(dependencies, routedDependency{Scope: scope, Revision: gate.ModRevision, Digest: string(gate.Value)})
		receipt, _ := routedReceiptKeys(s.root, p)
		receipts = append(receipts, receipt)
		conditions = append(conditions, recordCondition(names[i*3], assignment), recordCondition(names[i*3+1], watermark))
	}
	conditions = append(conditions, routedDependencyConditions(s.root, permit.TenantID, dependencies)...)
	proofRows, err := s.txn(ctx).If(conditions...).Then(routedDependencyReads(receipts)...).Commit()
	if err != nil || !proofRows.Succeeded {
		return nil, nil, pending
	}
	proofs, err := transactionReads(proofRows.Responses, len(receipts))
	if err != nil {
		return nil, nil, pending
	}
	for i, proof := range proofs {
		if !durableAuthRecord(proof, maxRoutedReceipt) || !sameDurableAssignment(rows[i*3+1], proof) {
			return nil, nil, pending
		}
		conditions = append(conditions, recordCondition(receipts[i], proof))
	}
	return dependencies, conditions, nil
}

func routedDependencyReads(keys []string) []clientv3.Op {
	ops := make([]clientv3.Op, 0, len(keys))
	for _, key := range keys {
		ops = append(ops, clientv3.OpGet(key))
	}
	return ops
}

package etcd

import (
	"context"
	"encoding/json"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// pinOpenWrtRoutedPublication keeps the previous blocking confirmation and
// its immutable history in the same compare set as the routing publication.
func (s *Store) pinOpenWrtRoutedPublication(ctx context.Context, tenant, resource string, expectedRevision, generation uint64,
	artifact []byte, planHash string,
) ([]clientv3.Cmp, error) {
	var header struct {
		SchemaVersion string `json:"schemaVersion"`
	}
	if json.Unmarshal(artifact, &header) != nil {
		return nil, controller.ErrPlanRejected
	}
	if header.SchemaVersion == compiler.OpenWrtPolicyReleaseSchema {
		r, err := compiler.VerifyOpenWrtPolicyRelease(artifact, tenant, planHash)
		if err != nil {
			return nil, controller.ErrPlanRejected
		}
		p := domain.InitialBlockPermit{TenantID: tenant, NodeID: r.NativePlan.Model.NodeID, NamespaceID: r.NativePlan.Model.NamespaceID, LeaseID: r.NativePlan.Model.Lease.LeaseID, ReleaseResourceID: resource, PreviousRevision: expectedRevision}
		_, conditions, err := s.pinOpenWrtPolicyBase(ctx, p, r.NativePlan.Preparation)
		return conditions, err
	}
	if header.SchemaVersion != compiler.OpenWrtRoutedReleaseSchema {
		return nil, nil
	}
	routed, err := compiler.VerifyOpenWrtRoutedRelease(artifact, tenant, planHash)
	if err != nil || expectedRevision == 0 {
		return nil, controller.ErrPlanConflict
	}
	_, conditions, err := s.pinOpenWrtRoutedBase(ctx, routed.NativePlan.Capability, resource, expectedRevision, generation)
	return conditions, err
}

func (s *Store) pinOpenWrtRoutedBase(ctx context.Context, c compiler.OpenWrtRoutedCapability, resource string, expectedRevision, generation uint64,
) (domain.SignedOpenWrtBlockInstallation, []clientv3.Cmp, error) {
	var empty domain.SignedOpenWrtBlockInstallation
	scope := domain.NodeRecoveryScope{TenantID: c.OwnerTenant, NodeID: c.NodeID, NamespaceID: c.NamespaceID}
	_, watermark := openWrtBlockReceiptKeys(s.root, scope, "")
	reply, err := s.txn(ctx).Then(clientv3.OpGet(watermark)).Commit()
	if err != nil {
		return empty, nil, controller.ErrOutcomeUnknown
	}
	rows, err := transactionReads(reply.Responses, 1)
	var proof domain.SignedOpenWrtBlockInstallation
	if err != nil || !durableAuthRecord(rows[0], maxRoutedReceipt) || digestBytes(rows[0].Value) != c.PreviousReceiptDigest ||
		decode(rows[0].Value, &proof) != nil || !validOpenWrtBlockReceipt(proof, s.writer.head, scope) {
		return empty, nil, controller.ErrPlanConflict
	}
	install := proof.Installation
	permit := install.Permit
	if permit.ReleaseResourceID != resource || permit.TargetRevision != expectedRevision || permit.InputGeneration >= generation ||
		permit.LeaseID != c.Preparation.Program.Lease.LeaseID || install.DefinitionsDigest != c.Preparation.Expected.DefinitionsDigest {
		return empty, nil, controller.ErrPlanConflict
	}
	history, _ := openWrtBlockReceiptKeys(s.root, scope, permit.OperationID)
	conditions := []clientv3.Cmp{recordCondition(watermark, rows[0])}
	reply, err = s.txn(ctx).If(conditions...).Then(clientv3.OpGet(history)).Commit()
	if err != nil || !reply.Succeeded {
		return empty, nil, controller.ErrPlanConflict
	}
	historyRows, err := transactionReads(reply.Responses, 1)
	if err != nil || !sameDurableAssignment(rows[0], historyRows[0]) {
		return empty, nil, controller.ErrPlanConflict
	}
	return proof, append(conditions, recordCondition(history, historyRows[0])), nil
}

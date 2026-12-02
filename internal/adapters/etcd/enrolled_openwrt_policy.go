package etcd

import (
	"context"
	"encoding/json"
	"strings"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

// EnrolledOpenWrtPolicyAssignment carries the exact node permit with either
// its activation projection or its durable receipt for read-only inspection.
type EnrolledOpenWrtPolicyAssignment struct {
	Permit   domain.InitialBlockPermit               `json:"permit"`
	Artifact json.RawMessage                         `json:"artifact,omitempty"`
	Receipt  *domain.SignedOpenWrtRoutedInstallation `json:"receipt,omitempty"`
}

func (s *Store) pollEnrolledOpenWrtPolicy(ctx context.Context, scope domain.NodeRecoveryScope, resource, operation string) ([]byte, error) {
	feed := newScopedOpenWrtPolicyFeed(s, scope, "")
	cursor, err := feed.Read(ctx)
	if err != nil || cursor.Permit == nil {
		return nil, err
	}
	p := *cursor.Permit
	if !validEnrolledOpenWrtPermit(p, scope) || p.ReleaseResourceID != resource {
		return nil, domain.ErrNodeEnrollmentDenied
	}
	if operation != "" && p.OperationID != operation {
		return nil, nil
	}
	reply := EnrolledOpenWrtPolicyAssignment{Permit: p, Receipt: cursor.Receipt}
	if cursor.Receipt == nil {
		assignment, err := feed.ReadAssignment(ctx, p)
		if err != nil {
			return nil, err
		}
		reply.Artifact = assignment.Artifact
	}
	wire, err := json.Marshal(reply)
	if err != nil || len(wire) > domain.EnrolledPolicyAssignmentLimit {
		return nil, ErrBlockPermit
	}
	return wire, nil
}

func validEnrolledOpenWrtPermit(p domain.InitialBlockPermit, scope domain.NodeRecoveryScope) bool {
	return p.RecoveryScope() == scope && p.Platform == domain.InitialBlockOpenWrtPolicy &&
		strings.HasPrefix(p.OperationID, openWrtPolicyAutoPrefix) && sandboxNodeID(p.OperationID)
}

func (s *Store) enrolledOpenWrtReportStore(ctx context.Context, scope domain.NodeRecoveryScope,
	certificate string, permit domain.InitialBlockPermit,
) (*Store, error) {
	if certificate == "" || !validEnrolledOpenWrtPermit(permit, scope) {
		return nil, domain.ErrNodeEnrollmentDenied
	}
	scoped, err := s.enrolledNativePolicyStore(ctx, scope, permit.ReleaseResourceID, certificate, domain.NodeEnrollmentOpenWrt, false)
	if err != nil {
		return nil, err
	}
	key := blockAssignmentKey(s.root, permit)
	operation := openWrtPolicyOperationKey(s.root, scope, permit.OperationID)
	got, err := scoped.txn(ctx).Then(clientv3.OpGet(key), clientv3.OpGet(operation)).Commit()
	if err != nil {
		return nil, err
	}
	p, err := readBlockPermit(got, key, permit.TenantID, permit.NodeID, permit.NamespaceID, permit.OperationID)
	if err != nil || p != permit {
		return nil, domain.ErrOpenWrtRoutedReceipt
	}
	rows, err := transactionReads(got.Responses, 2)
	if err != nil {
		return nil, err
	}
	scoped.enrollment.guards = append(scoped.enrollment.guards, recordCondition(key, rows[0]), recordCondition(operation, rows[1]))
	return scoped, nil
}

func (s *Store) RecordEnrolledOpenWrtRoutedInstallation(ctx context.Context, scope domain.NodeRecoveryScope,
	certificate string, proof domain.SignedOpenWrtRoutedInstallation,
) error {
	scoped, err := s.enrolledOpenWrtReportStore(ctx, scope, certificate, proof.Installation.Permit)
	if err != nil {
		return err
	}
	return scoped.RecordOpenWrtRoutedInstallation(ctx, proof)
}

func (s *Store) RecordEnrolledOpenWrtPolicyReadiness(ctx context.Context, scope domain.NodeRecoveryScope,
	certificate string, proof domain.SignedOpenWrtPolicyReadiness,
) error {
	scoped, err := s.enrolledOpenWrtReportStore(ctx, scope, certificate, proof.Observation.Permit)
	if err != nil {
		return err
	}
	return scoped.RecordOpenWrtPolicyReadiness(ctx, proof)
}

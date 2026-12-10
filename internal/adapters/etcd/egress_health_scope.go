package etcd

import (
	"context"
	"strings"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

// DeploymentScope maps one enrolled deployment resource back to the node and
// namespace that registered it. The console never derives a scope from an
// opaque identifier; it only uses what the enrollment recorded.
func (s *Store) DeploymentScope(ctx context.Context, tenant, resource string) (domain.NodeRecoveryScope, bool) {
	var empty domain.NodeRecoveryScope
	if s == nil || s.client == nil || ctx == nil || !sandboxNodeID(tenant) || !domain.IsEnrolledPolicyTargetResourceID(resource) {
		return empty, false
	}
	reply, err := s.txn(ctx).Then(clientv3.OpGet(nodeEnrollmentPrefix(s.root, tenant), clientv3.WithPrefix())).Commit()
	if err != nil {
		return empty, false
	}
	for _, row := range reply.Responses[0].GetResponseRange().Kvs {
		id := strings.TrimPrefix(string(row.Key), nodeEnrollmentPrefix(s.root, tenant))
		record, err := decodeNodeEnrollment(row, tenant, id)
		if err != nil {
			continue
		}
		if domain.EnrolledPolicyTargetResourceID(record.Scope) == resource {
			return record.Scope, record.CurrentCertificate != nil
		}
	}
	return empty, false
}

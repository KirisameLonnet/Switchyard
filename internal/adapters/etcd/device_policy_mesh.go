package etcd

import (
	"context"
	"strings"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// DeviceMeshOwner resolves the same immutable namespace owner used by
// publication. Browser callers must authorize that policy separately before
// disclosing the resource or selecting a release.
func (s *Store) DeviceMeshOwner(ctx context.Context, role controller.AtomicCommit, scope domain.NodeRecoveryScope) (string, bool, error) {
	if scope.TenantID != role.TenantID || !domain.IsRoleBindingResourceID(role.ResourceID) {
		return "", false, controller.ErrInvalidRequest
	}
	key := meshRoutingOwnerKey(s.root, scope.NodeID, scope.NamespaceID)
	rows, err := s.readAuthorizedWorkRanges(ctx, role, keysFor(s.root, role, 0, ""), nil, []clientv3.Op{clientv3.OpGet(key)})
	if err != nil {
		return "", false, err
	}
	row := oneWorkListRow(rows[0])
	if row == nil {
		return "", false, nil
	}
	if !immutableKV(row) || !durableAuthRecord(row, 1024) {
		return "", false, controller.ErrOutcomeUnknown
	}
	owner, encoded, ok := strings.Cut(string(row.Value), ".")
	resource, valid := canonicalCatalogComponent(encoded)
	if !ok || !valid || !domain.ValidPolicyPackageScope(scope.TenantID, resource) {
		return "", false, controller.ErrOutcomeUnknown
	}
	if owner != component(scope.TenantID) {
		return "", true, nil
	}
	return resource, true, nil
}

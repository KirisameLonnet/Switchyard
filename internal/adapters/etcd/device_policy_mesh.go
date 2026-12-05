package etcd

import (
	"context"
	"strings"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type DeviceMeshRelease struct {
	WorkID, PlanHash string
	Paths            []compiler.MeshPathPin
	WithdrawnRoles   map[compiler.RouteScope][]string
	identity         domain.RouteStageRelease
}

// ReadDeviceMeshRelease pins the current policy and its immutable release.
// The caller authorizes the policy read and the device scope independently.
func (s *Store) ReadDeviceMeshRelease(ctx context.Context, request controller.AtomicCommit) (DeviceMeshRelease, error) {
	var empty DeviceMeshRelease
	keys := keysFor(s.root, request, 0, "")
	head, err := s.readAuthorizedWorkRanges(ctx, request, keys, nil, []clientv3.Op{clientv3.OpGet(keys.current)})
	if err != nil {
		return empty, err
	}
	current := oneWorkListRow(head[0])
	version, err := readCurrent(current)
	if err != nil || version.Revision != request.ExpectedRevision {
		return empty, controller.ErrRevisionConflict
	}
	keys = keysFor(s.root, request, version.Revision, version.WorkID)
	guards := []clientv3.Cmp{recordCondition(keys.current, current)}
	rows, err := s.readAuthorizedWorkRanges(ctx, request, keys, guards, []clientv3.Op{
		clientv3.OpGet(keys.version), clientv3.OpGet(keys.work), clientv3.OpGet(keys.audit), clientv3.OpGet(releaseKey(keys)),
	})
	if err != nil {
		return empty, err
	}
	history := make([]*mvccpb.KeyValue, len(rows))
	for i, result := range rows {
		history[i] = oneWorkListRow(result)
	}
	var work workRecord
	if verifyHistory(history, request.TenantID, request.ResourceID, version.Revision, version.WorkID, version.Digest, "") != nil ||
		decode(history[1].Value, &work) != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	publication, valid := readPublication(history[3], request.TenantID, request.ResourceID, version.WorkID, version.Revision, work.PlanHash, work.ArtifactDigest)
	if !valid {
		return empty, controller.ErrOutcomeUnknown
	}
	raw, ok := s.releaseBytes(ctx, publication)
	if !ok {
		return empty, controller.ErrOutcomeUnknown
	}
	paths, withdrawn, err := compiler.PublishedMeshDeviceRoutes(raw, request.TenantID, work.PlanHash)
	if err != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	if publication.hasObject() {
		guards = append(guards, recordCondition(releaseKey(keys), history[3]))
		if _, err := s.readAuthorizedWorkRanges(ctx, request, keys, guards, nil); err != nil {
			return empty, err
		}
	}
	return DeviceMeshRelease{WorkID: version.WorkID, PlanHash: work.PlanHash, Paths: paths, WithdrawnRoles: withdrawn,
		identity: domain.RouteStageRelease{ResourceID: publication.ResourceID, WorkID: publication.WorkID,
			Revision: publication.Revision, InputGeneration: publication.InputGeneration, PlanHash: publication.PlanHash,
			ArtifactDigest: work.ArtifactDigest}}, nil
}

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

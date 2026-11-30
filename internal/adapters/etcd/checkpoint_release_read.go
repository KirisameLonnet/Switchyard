package etcd

import (
	"bytes"
	"context"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/controller"
)

// ReadRestoredRelease is an operator read while both authorities remain in
// maintenance. The caller's etcd credentials must allow the full sealed scan;
// this does not grant a runtime read or bypass its resource authorization.
// Work, immutable intent, audit and manifest are taken from the exact pinned
// snapshot which matches the independently recorded checkpoint.
func (m *WriterMaintenance) ReadRestoredRelease(ctx context.Context, restored *clientv3.Client, root string, clusterID uint64,
	tenant, resource, workID string,
) (controller.WorkRecord, error) {
	var empty controller.WorkRecord
	if !m.checkpointReady(ctx, root) || restored == nil || !sandboxNodeID(tenant) || !sandboxNodeID(resource) || !validWorkID(workID) {
		return empty, ErrCheckpoint
	}
	request := controller.AtomicCommit{TenantID: tenant, ResourceID: resource}
	base := keysFor(root, request, 0, workID)
	peek, err := restored.Get(ctx, base.work)
	if err != nil || peek == nil || peek.Header == nil || peek.Header.ClusterId != clusterID || len(peek.Kvs) != 1 || !durableAuthRecord(peek.Kvs[0], 64<<10) || !immutableKV(peek.Kvs[0]) {
		return empty, ErrCheckpointRelease
	}
	var work workRecord
	if decode(peek.Kvs[0].Value, &work) != nil || work.TenantID != tenant || work.ResourceID != resource || work.WorkID != workID || work.Revision == 0 || !validWorkPlan(work) || work.PlanHash == "" {
		return empty, ErrCheckpointRelease
	}
	keys := keysFor(root, request, work.Revision, workID)
	names := []string{keys.version, keys.work, keys.audit, releaseKey(keys)}
	rows := make([]*mvccpb.KeyValue, len(names))
	checkpoint, err := m.compareRestoredCheckpoint(ctx, restored, root, clusterID, func(kv *mvccpb.KeyValue) error {
		for i, name := range names {
			if string(kv.Key) == name {
				copy := *kv
				copy.Key, copy.Value = bytes.Clone(kv.Key), bytes.Clone(kv.Value)
				rows[i] = &copy
			}
		}
		return nil
	})
	if err != nil {
		return empty, err
	}
	if verifyHistory(rows, tenant, resource, work.Revision, workID, "", "") != nil || !bytes.Equal(rows[1].Value, peek.Kvs[0].Value) || rows[1].ModRevision != peek.Kvs[0].ModRevision {
		return empty, ErrCheckpointRelease
	}
	publication, ok := readPublication(rows[3], tenant, resource, workID, work.Revision, work.PlanHash, work.ArtifactDigest)
	if !ok {
		return empty, ErrCheckpointRelease
	}
	raw, ok := readReleaseBytes(ctx, m.releaseObjects, publication)
	if !ok {
		return empty, ErrCheckpointRelease
	}
	final, exists, err := m.loadCheckpoint(ctx)
	if err != nil || !exists || final != checkpoint {
		return empty, ErrCheckpoint
	}
	return controller.WorkRecord{TenantID: tenant, ResourceID: resource, WorkID: workID, Revision: work.Revision,
		PlanHash: work.PlanHash, ArtifactDigest: work.ArtifactDigest, Artifact: &controller.WorkArtifact{Content: raw}}, nil
}

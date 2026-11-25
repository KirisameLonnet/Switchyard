package etcd

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/adapters/s3release"
)

var ErrCheckpointRelease = errors.New("sealed release object is unavailable or does not match its immutable manifest")

// WithReleaseObjects supplies the read side for the maintenance workflow.
// Pure inline histories can still use the original configuration.
func (m *WriterMaintenance) WithReleaseObjects(objects *s3release.Store) *WriterMaintenance {
	if m == nil || objects == nil {
		return m
	}
	configured := *m
	configured.releaseObjects = objects
	return &configured
}

func (m *WriterMaintenance) scanReleaseCheckpoint(ctx context.Context, client *clientv3.Client, root string, clusterID uint64,
	visit func(*mvccpb.KeyValue) error, projection func(*mvccpb.KeyValue) ([]byte, []byte, error)) (checkpointScan, error) {
	releases := checkpointReleases{reader: m.releaseObjects, prefix: root + "/tenants/"}
	scan, err := scanCheckpointProjected(ctx, client, root, clusterID, func(kv *mvccpb.KeyValue) error {
		if err := releases.verify(ctx, kv); err != nil {
			return err
		}
		if visit != nil {
			return visit(kv)
		}
		return nil
	}, projection)
	if err == nil && releases.manifest != "" {
		return checkpointScan{}, ErrCheckpointRelease
	}
	return scan, err
}

type checkpointReleases struct {
	reader   releaseObjectReader
	prefix   string
	manifest string
	work     workRecord
	creation int64
}

// Work and its release manifest are adjacent in the pinned, ordered scan.
// Pairing them detects a missing manifest as well as missing object bytes.
func (c *checkpointReleases) verify(ctx context.Context, kv *mvccpb.KeyValue) error {
	key := string(kv.Key)
	if c.manifest != "" {
		if key != c.manifest || kv.CreateRevision != c.creation {
			return ErrCheckpointRelease
		}
		work := c.work
		publication, valid := readPublication(kv, work.TenantID, work.ResourceID, work.WorkID, work.Revision, work.PlanHash, work.ArtifactDigest)
		if !valid {
			return ErrCheckpointRelease
		}
		if _, verified := readReleaseBytes(ctx, c.reader, publication); !verified {
			return ErrCheckpointRelease
		}
		c.manifest = ""
		return nil
	}
	tenantPath, matched := strings.CutPrefix(key, c.prefix)
	if !matched {
		return nil
	}
	tenantKey, workPath, _ := strings.Cut(tenantPath, "/")
	workPath, matched = strings.CutPrefix(workPath, "work/")
	if !matched || strings.Contains(workPath, "/") {
		return nil
	}
	workKey, manifest := strings.CutSuffix(workPath, "-release")
	plain, err := base64.RawURLEncoding.DecodeString(workKey)
	workID := string(plain)
	if err != nil || !validWorkID(workID) || component(workID) != workKey {
		return nil
	}
	var work workRecord
	if manifest || !durableAuthRecord(kv, 8<<10) || !immutableKV(kv) || decode(kv.Value, &work) != nil ||
		work.WorkID != workID || !sandboxNodeID(work.TenantID) || !sandboxNodeID(work.ResourceID) ||
		work.Revision == 0 || component(work.TenantID) != tenantKey || !validWorkPlan(work) {
		return ErrCheckpointRelease
	}
	if work.PlanHash != "" {
		c.work, c.manifest, c.creation = work, key+"-release", kv.CreateRevision
	}
	return nil
}

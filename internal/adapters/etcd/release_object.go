package etcd

import (
	"context"

	"go.etcd.io/etcd/api/v3/mvccpb"

	"switchyard/internal/adapters/s3release"
)

type releaseObjectReader interface {
	Read(context.Context, s3release.Reference) ([]byte, error)
}

type releaseObjectStore interface {
	releaseObjectReader
	Stage(context.Context, s3release.Reference, []byte) error
}

// WithReleaseObjects returns an assembly-time copy with external storage.
// Other users of the original store retain their existing capabilities.
func (s *Store) WithReleaseObjects(objects *s3release.Store) *Store {
	if s == nil || objects == nil {
		return s
	}
	configured := *s
	configured.releaseObjects = objects
	return &configured
}

func (r releaseRecord) objectReference() s3release.Reference {
	return s3release.Reference{TenantID: r.TenantID, ResourceID: r.ResourceID, SHA256: r.ObjectDigest, Size: r.ObjectSize}
}

func (r releaseRecord) hasObject() bool { return r.ObjectDigest != "" || r.ObjectSize != 0 }

func (s *Store) releaseBytes(ctx context.Context, record releaseRecord) ([]byte, bool) {
	return readReleaseBytes(ctx, s.releaseObjects, record)
}

func readReleaseBytes(ctx context.Context, reader releaseObjectReader, record releaseRecord) ([]byte, bool) {
	if !record.hasObject() {
		return record.Artifact, true
	}
	if reader == nil {
		return nil, false
	}
	data, err := reader.Read(ctx, record.objectReference())
	return data, err == nil && len(data) == record.ObjectSize && digestBytes(data) == record.ObjectDigest
}

// The structural Work verification pins the manifest to its etcd transaction.
// This additional check verifies any referenced bytes before using that Work.
func (s *Store) verifyReleaseObject(ctx context.Context, kv *mvccpb.KeyValue) (external, valid bool) {
	if kv == nil {
		return false, true
	}
	var publication releaseRecord
	if decode(kv.Value, &publication) != nil {
		return false, false
	}
	_, valid = s.releaseBytes(ctx, publication)
	return publication.hasObject(), valid
}

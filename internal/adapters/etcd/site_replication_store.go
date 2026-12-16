package etcd

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/sitereplication"
)

// SiteReplicationStore is the etcd implementation of sitereplication.Store.
//
// The replicated objects stay exactly where the application keeps them. The
// replicator's own state lives beside the intent root, never inside it, so the
// root-emptiness check of the writer bootstrap and every root-wide scan keep
// their meaning:
//
//	<root>-site-replication/meta/<key>      sidecar: version vector, origin, recorded mod_revision, tombstone
//	<root>-site-replication/conflict/<key>  both versions of an unresolved concurrent change
//
// <key> is the unpadded base64url form of the object's full key. Writes go
// through the same fenced transaction as every other intent write, so a stale
// process cannot replicate after its epoch is gone.
type SiteReplicationStore struct {
	store *Store
	root  string
	base  string
}

var _ sitereplication.Store = (*SiteReplicationStore)(nil)

// SiteReplicationRoot is the prefix that holds the replicator's sidecars for
// an intent root.
func SiteReplicationRoot(root string) string { return root + "-site-replication/" }

// NewSiteReplicationStore binds the replicator's storage to a commit store.
func NewSiteReplicationStore(s *Store) (*SiteReplicationStore, error) {
	if s == nil || s.client == nil || s.root == "" {
		return nil, ErrIndependentEpochRequired
	}
	return &SiteReplicationStore{store: s, root: s.root, base: SiteReplicationRoot(s.root)}, nil
}

// Root returns the intent root the rule patterns are relative to.
func (r *SiteReplicationStore) Root() string { return r.root }

func (r *SiteReplicationStore) metaKey(key string) string {
	return r.base + "meta/" + base64.RawURLEncoding.EncodeToString([]byte(key))
}

func (r *SiteReplicationStore) conflictKey(key string) string {
	return r.base + "conflict/" + base64.RawURLEncoding.EncodeToString([]byte(key))
}

func decodeSidecarKey(prefix string, raw []byte) (string, bool) {
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(string(raw), prefix))
	return string(decoded), err == nil
}

// Load reads the object, its sidecar and its conflict in one transaction.
func (r *SiteReplicationStore) Load(ctx context.Context, key string) (sitereplication.Snapshot, error) {
	var snap sitereplication.Snapshot
	reply, err := r.store.client.Txn(ctx).Then(clientv3.OpGet(key), clientv3.OpGet(r.metaKey(key)), clientv3.OpGet(r.conflictKey(key))).Commit()
	if err != nil {
		return snap, err
	}
	reads, err := transactionReads(reply.Responses, 3)
	if err != nil {
		return snap, err
	}
	if kv := reads[0]; kv != nil {
		snap.Exists, snap.Value, snap.ModRev = true, append([]byte(nil), kv.Value...), kv.ModRevision
	}
	if kv := reads[1]; kv != nil {
		var meta sitereplication.Meta
		if err := json.Unmarshal(kv.Value, &meta); err != nil {
			return snap, err
		}
		snap.Meta, snap.MetaRev = &meta, kv.ModRevision
	}
	if kv := reads[2]; kv != nil {
		var conflict sitereplication.Conflict
		if err := json.Unmarshal(kv.Value, &conflict); err != nil {
			return snap, err
		}
		snap.Conflict, snap.ConflictRev = &conflict, kv.ModRevision
	}
	return snap, nil
}

// unchanged compares the object, sidecar and conflict with the snapshot.
func (r *SiteReplicationStore) unchanged(key string, from sitereplication.Snapshot) []clientv3.Cmp {
	return []clientv3.Cmp{
		clientv3.Compare(clientv3.ModRevision(key), "=", from.ModRev),
		clientv3.Compare(clientv3.ModRevision(r.metaKey(key)), "=", from.MetaRev),
		clientv3.Compare(clientv3.ModRevision(r.conflictKey(key)), "=", from.ConflictRev),
	}
}

func (r *SiteReplicationStore) commit(ctx context.Context, key string, from sitereplication.Snapshot, ops ...clientv3.Op) (bool, error) {
	reply, err := r.store.txn(ctx).If(r.unchanged(key, from)...).Then(ops...).Commit()
	if err != nil {
		return false, err
	}
	return reply.Succeeded, nil
}

func putJSON(key string, value any) (clientv3.Op, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return clientv3.Op{}, err
	}
	return clientv3.OpPut(key, string(raw)), nil
}

// SaveMeta replaces the sidecar.
func (r *SiteReplicationStore) SaveMeta(ctx context.Context, key string, from sitereplication.Snapshot, meta sitereplication.Meta) (bool, error) {
	op, err := putJSON(r.metaKey(key), meta)
	if err != nil {
		return false, err
	}
	return r.commit(ctx, key, from, op)
}

// DropMeta removes the sidecar of a reclaimed tombstone.
func (r *SiteReplicationStore) DropMeta(ctx context.Context, key string, from sitereplication.Snapshot) (bool, error) {
	return r.commit(ctx, key, from, clientv3.OpDelete(r.metaKey(key)))
}

func (r *SiteReplicationStore) objectOps(key string, value []byte, tombstone, write bool) []clientv3.Op {
	switch {
	case !write:
		return nil
	case tombstone:
		return []clientv3.Op{clientv3.OpDelete(key)}
	}
	return []clientv3.Op{clientv3.OpPut(key, string(value))}
}

// ApplyRemote writes a replicated version and its sidecar atomically and
// clears the key's conflict.
func (r *SiteReplicationStore) ApplyRemote(ctx context.Context, key string, from sitereplication.Snapshot, entry sitereplication.Entry, meta sitereplication.Meta, write bool) (bool, error) {
	op, err := putJSON(r.metaKey(key), meta)
	if err != nil {
		return false, err
	}
	ops := append(r.objectOps(key, entry.Value, entry.Tombstone, write), op, clientv3.OpDelete(r.conflictKey(key)))
	return r.commit(ctx, key, from, ops...)
}

// SaveConflict records both sides of a concurrent change.
func (r *SiteReplicationStore) SaveConflict(ctx context.Context, key string, from sitereplication.Snapshot, conflict sitereplication.Conflict) (bool, error) {
	op, err := putJSON(r.conflictKey(key), conflict)
	if err != nil {
		return false, err
	}
	return r.commit(ctx, key, from, op)
}

// ResolveLocal writes a resolution as a local version and clears the conflict.
func (r *SiteReplicationStore) ResolveLocal(ctx context.Context, key string, from sitereplication.Snapshot, value []byte, tombstone bool, meta sitereplication.Meta, write bool) (bool, error) {
	op, err := putJSON(r.metaKey(key), meta)
	if err != nil {
		return false, err
	}
	ops := append(r.objectOps(key, value, tombstone, write), op, clientv3.OpDelete(r.conflictKey(key)))
	return r.commit(ctx, key, from, ops...)
}

func (r *SiteReplicationStore) list(ctx context.Context, prefix string, each func(*mvccpb.KeyValue) error) error {
	reply, err := r.store.client.Get(ctx, prefix, clientv3.WithPrefix(), clientv3.WithSort(clientv3.SortByKey, clientv3.SortAscend))
	if err != nil {
		return err
	}
	for _, kv := range reply.Kvs {
		if err := each(kv); err != nil {
			return err
		}
	}
	return nil
}

// ListConflicts returns every unresolved conflict.
func (r *SiteReplicationStore) ListConflicts(ctx context.Context) ([]sitereplication.Conflict, error) {
	var out []sitereplication.Conflict
	err := r.list(ctx, r.base+"conflict/", func(kv *mvccpb.KeyValue) error {
		var c sitereplication.Conflict
		if err := json.Unmarshal(kv.Value, &c); err != nil {
			return err
		}
		out = append(out, c)
		return nil
	})
	return out, err
}

// ListMeta returns every sidecar by object key.
func (r *SiteReplicationStore) ListMeta(ctx context.Context) (map[string]sitereplication.Meta, error) {
	out := map[string]sitereplication.Meta{}
	prefix := r.base + "meta/"
	err := r.list(ctx, prefix, func(kv *mvccpb.KeyValue) error {
		key, ok := decodeSidecarKey(prefix, kv.Key)
		if !ok {
			return errors.New("site replication: malformed sidecar key")
		}
		var m sitereplication.Meta
		if err := json.Unmarshal(kv.Value, &m); err != nil {
			return err
		}
		out[key] = m
		return nil
	})
	return out, err
}

// ListObjects lists the keys of existing replicable objects at one revision.
func (r *SiteReplicationStore) ListObjects(ctx context.Context, include func(string) bool) ([]string, int64, error) {
	prefix := r.root + "/"
	var keys []string
	var revision int64
	next := prefix
	end := clientv3.GetPrefixRangeEnd(prefix)
	for {
		opts := []clientv3.OpOption{clientv3.WithRange(end), clientv3.WithKeysOnly(), clientv3.WithLimit(1000)}
		if revision != 0 {
			opts = append(opts, clientv3.WithRev(revision))
		}
		reply, err := r.store.client.Get(ctx, next, opts...)
		if err != nil {
			return nil, 0, err
		}
		if revision == 0 {
			revision = reply.Header.Revision
		}
		for _, kv := range reply.Kvs {
			if include(string(kv.Key)) {
				keys = append(keys, string(kv.Key))
			}
		}
		if !reply.More || len(reply.Kvs) == 0 {
			return keys, revision, nil
		}
		next = string(reply.Kvs[len(reply.Kvs)-1].Key) + "\x00"
	}
}

// Watch streams the keys changed after a revision. The channel closes when the
// watch is canceled, compacted or loses its member; the caller rescans.
func (r *SiteReplicationStore) Watch(ctx context.Context, after int64) <-chan sitereplication.WatchEvent {
	out := make(chan sitereplication.WatchEvent, 256)
	go func() {
		defer close(out)
		watch := r.store.client.Watch(clientv3.WithRequireLeader(ctx), r.root+"/", clientv3.WithPrefix(), clientv3.WithRev(after+1))
		for resp := range watch {
			if err := resp.Err(); err != nil {
				select {
				case out <- sitereplication.WatchEvent{Err: err}:
				case <-ctx.Done():
				}
				return
			}
			for _, ev := range resp.Events {
				select {
				case out <- sitereplication.WatchEvent{Key: string(ev.Kv.Key), Revision: ev.Kv.ModRevision}:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return out
}

// WithSiteID returns a store that qualifies the identifiers and keys two sites
// could both create with the site's identifier. An empty site keeps the
// single-site layout.
func (s *Store) WithSiteID(site string) *Store {
	configured := *s
	configured.site = site
	return &configured
}

// SiteID returns the configured site identifier.
func (s *Store) SiteID() string { return s.site }

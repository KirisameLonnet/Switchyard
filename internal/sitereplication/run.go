package sitereplication

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Run replicates until ctx ends. Local changes are versioned continuously,
// whether or not the peer is reachable; the connection to the peer is retried
// and reconciled in full every time it comes back.
func (r *Replicator) Run(ctx context.Context, peer Peer) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.watchLocal(ctx)
	}()
	r.syncLoop(ctx, peer)
	<-done
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// Scan versions every replicable object and every deletion made while the
// replicator was not watching, and returns the revision to watch from.
func (r *Replicator) Scan(ctx context.Context) (int64, error) {
	keys, revision, err := r.store.ListObjects(ctx, r.replicated)
	if err != nil {
		return 0, err
	}
	present := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		present[key] = struct{}{}
		if _, err := r.Observe(ctx, key); err != nil {
			return 0, err
		}
	}
	metas, err := r.store.ListMeta(ctx)
	if err != nil {
		return 0, err
	}
	for key, m := range metas {
		if _, ok := present[key]; !ok && !m.Tombstone {
			if _, err := r.Observe(ctx, key); err != nil {
				return 0, err
			}
		}
	}
	return revision, nil
}

func (r *Replicator) watchLocal(ctx context.Context) {
	for ctx.Err() == nil {
		revision, err := r.Scan(ctx)
		if err != nil {
			r.noteError(err)
			if !sleep(ctx, r.cfg.RetryInterval) {
				return
			}
			continue
		}
		for ev := range r.store.Watch(ctx, revision) {
			if ev.Err != nil {
				break
			}
			if _, err := r.Observe(ctx, ev.Key); err != nil {
				r.noteError(err)
				break // rescan: the failed key is picked up again
			}
		}
		if !sleep(ctx, time.Second) {
			return
		}
	}
}

func (r *Replicator) noteError(err error) {
	r.mu.Lock()
	r.status.LastError = err.Error()
	r.mu.Unlock()
}

func (r *Replicator) setConnected(up bool, err error) {
	r.mu.Lock()
	was := r.status.Connected
	r.status.Connected = up
	if up {
		r.status.LastContact = r.cfg.Clock()
		r.status.LastError = ""
	} else if err != nil {
		r.status.LastError = err.Error()
	}
	r.mu.Unlock()
	if up && !was {
		r.event(EventPeerConnected, "", "")
	}
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (r *Replicator) syncLoop(ctx context.Context, peer Peer) {
	reported := false
	for ctx.Err() == nil {
		err := r.session(ctx, peer, func() { reported = false })
		if ctx.Err() != nil {
			return
		}
		r.setConnected(false, err)
		if errors.Is(err, ErrIncompatibleProtocol) || errors.Is(err, ErrWrongPeer) {
			r.mu.Lock()
			r.status.ProtocolRefused = errors.Is(err, ErrIncompatibleProtocol)
			r.mu.Unlock()
			if !reported {
				r.event(EventProtocolRefused, "", err.Error())
				reported = true
			}
		} else if !reported {
			r.event(EventPeerUnreachable, "", errText(err))
			reported = true
		}
		if !sleep(ctx, r.cfg.RetryInterval) {
			return
		}
	}
}

// session runs one connection: handshake, full reconciliation, then streaming
// of queued changes with periodic reconciliation until an error ends it.
func (r *Replicator) session(ctx context.Context, peer Peer, up func()) error {
	remote, err := peer.Hello(ctx, Hello{Site: r.cfg.Site, Protocol: ProtocolVersion})
	if err != nil {
		return err
	}
	if remote.Protocol != ProtocolVersion {
		return ErrIncompatibleProtocol
	}
	if r.cfg.Peer != "" && remote.Site != r.cfg.Peer {
		return ErrWrongPeer
	}
	r.setConnected(true, nil)
	up()
	r.mu.Lock()
	r.status.ProtocolRefused = false
	r.mu.Unlock()
	if err := r.Reconcile(ctx, peer); err != nil {
		r.event(EventReplicationStalled, "", err.Error())
		return err
	}
	tick := time.NewTicker(r.cfg.ReconcileInterval)
	defer tick.Stop()
	beat := time.NewTicker(r.cfg.HeartbeatInterval)
	defer beat.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-r.wake:
			if err := r.Flush(ctx, peer); err != nil {
				r.event(EventReplicationStalled, "", err.Error())
				return err
			}
		case <-beat.C:
			if _, err := peer.Hello(ctx, Hello{Site: r.cfg.Site, Protocol: ProtocolVersion}); err != nil {
				return err
			}
			r.mu.Lock()
			r.status.LastContact = r.cfg.Clock()
			r.mu.Unlock()
		case <-tick.C:
			if err := r.Reconcile(ctx, peer); err != nil {
				r.event(EventReplicationStalled, "", err.Error())
				return err
			}
		}
	}
}

func (r *Replicator) takeQueue() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	keys := make([]string, 0, len(r.queue))
	for key := range r.queue {
		keys = append(keys, key)
	}
	clear(r.queue)
	slices.Sort(keys)
	return keys
}

// Flush pushes the queued local changes. On failure the keys stay queued.
func (r *Replicator) Flush(ctx context.Context, peer Peer) error {
	return r.push(ctx, peer, r.takeQueue(), true)
}

func (r *Replicator) push(ctx context.Context, peer Peer, keys []string, requeue bool) error {
	sortForApply(keys)
	for start := 0; start < len(keys); {
		var entries []Entry
		size, end := 0, start
		for ; end < len(keys) && len(entries) < pushBatch && size < maxBatchBytes; end++ {
			e, ok, err := r.entryFor(ctx, keys[end])
			if err != nil {
				r.requeue(keys[start:], requeue)
				return err
			}
			if ok {
				entries = append(entries, e)
				size += len(e.Key) + len(e.Value)
			}
		}
		begin := start
		start = end
		if len(entries) == 0 {
			continue
		}
		results, err := peer.Push(ctx, entries)
		if err != nil {
			r.requeue(keys[begin:], requeue)
			return err
		}
		r.mu.Lock()
		r.status.Pushed += uint64(len(entries))
		r.status.LastContact = r.cfg.Clock()
		r.mu.Unlock()
		if len(results) != len(entries) {
			r.requeue(keys[begin:], requeue)
			return fmt.Errorf("site replication: peer answered %d of %d entries", len(results), len(entries))
		}
		for i, res := range results {
			if entries[i].Tombstone && (res.Outcome == Applied || res.Outcome == Duplicate) {
				if err := r.acknowledge(ctx, entries[i]); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (r *Replicator) requeue(keys []string, enabled bool) {
	if !enabled {
		return
	}
	for _, key := range keys {
		r.enqueue(key)
	}
}

// acknowledge records that the peer holds the tombstone and reclaims it: a
// tombstone is kept until the other site has confirmed it.
func (r *Replicator) acknowledge(ctx context.Context, sent Entry) error {
	for range maxAttempts {
		snap, err := r.store.Load(ctx, sent.Key)
		if err != nil {
			return err
		}
		m := snap.Meta
		if m == nil || !m.Tombstone || m.LocalOnly || snap.Exists || m.Pending || Compare(m.VV, sent.VV) != Equal {
			return nil
		}
		ok, err := r.store.DropMeta(ctx, sent.Key, snap)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
	}
	return nil
}

// Reconcile compares the full version summaries of both sites and moves
// whatever either side lacks: pull what the peer has newer or concurrently,
// push what is newer here, acknowledge tombstones both sides hold.
func (r *Replicator) Reconcile(ctx context.Context, peer Peer) error {
	remote, err := peer.Summary(ctx)
	if err != nil {
		return err
	}
	if _, err := r.Scan(ctx); err != nil {
		return err
	}
	local, err := r.store.ListMeta(ctx)
	if err != nil {
		return err
	}
	remoteBy := make(map[string]SummaryEntry, len(remote))
	for _, s := range remote {
		remoteBy[s.Key] = s
	}
	var pull, push []string
	var acked []Entry
	now := r.nowMS()
	for key, m := range local {
		if !r.replicated(key) {
			continue
		}
		if m.LocalOnly && m.Tombstone && now-m.UpdatedAtMS > r.cfg.TombstoneRetention.Milliseconds() {
			if snap, err := r.store.Load(ctx, key); err == nil && !snap.Exists && snap.Meta != nil && snap.Meta.LocalOnly {
				_, _ = r.store.DropMeta(ctx, key, snap)
			}
			continue
		}
		rs, ok := remoteBy[key]
		if !ok {
			if !m.LocalOnly {
				push = append(push, key)
			}
			continue
		}
		switch Compare(m.VV, rs.VV) {
		case Equal:
			if m.Tombstone && !m.LocalOnly && rs.Tombstone {
				acked = append(acked, Entry{Key: key, VV: m.VV, Tombstone: true})
			}
		case Dominates:
			if !m.LocalOnly {
				push = append(push, key)
			}
		case Dominated:
			pull = append(pull, key)
		case Concurrent:
			pull = append(pull, key)
			if !m.LocalOnly {
				push = append(push, key)
			}
		}
	}
	for key, rs := range remoteBy {
		if _, ok := local[key]; !ok && !rs.Tombstone && r.replicated(key) {
			pull = append(pull, key)
		}
	}
	sortForApply(pull)
	sortForApply(push)
	for start := 0; start < len(pull); start += pushBatch {
		entries, err := peer.Fetch(ctx, pull[start:min(start+pushBatch, len(pull))])
		if err != nil {
			return err
		}
		slices.SortStableFunc(entries, func(a, b Entry) int {
			if ra, rb := applyRank(a.Key), applyRank(b.Key); ra != rb {
				return ra - rb
			}
			return strings.Compare(a.Key, b.Key)
		})
		for _, e := range entries {
			outcome, err := r.Receive(ctx, e)
			if err != nil {
				return err
			}
			r.countOutcome(outcome)
		}
	}
	if err := r.push(ctx, peer, push, false); err != nil {
		return err
	}
	for _, e := range acked {
		if err := r.acknowledge(ctx, e); err != nil {
			return err
		}
	}
	r.mu.Lock()
	r.status.Reconciliations++
	r.status.LastContact = r.cfg.Clock()
	r.mu.Unlock()
	if conflicts, err := r.store.ListConflicts(ctx); err == nil {
		r.mu.Lock()
		r.status.OpenConflicts = len(conflicts)
		r.mu.Unlock()
	}
	r.event(EventReconciled, "", fmt.Sprintf("pulled %d pushed %d", len(pull), len(push)))
	return nil
}

// Conflicts lists the unresolved conflicts of this site.
func (r *Replicator) Conflicts(ctx context.Context) ([]Conflict, error) {
	return r.store.ListConflicts(ctx)
}

// Choice selects how a conflict is resolved.
type Choice uint8

const (
	// KeepLocal keeps this site's version as the resolution.
	KeepLocal Choice = iota
	// TakeRemote adopts the peer's version as the resolution.
	TakeRemote
	// Custom writes new content (or a deletion) as the resolution.
	Custom
)

// Resolution is a decision for one conflicted key.
type Resolution struct {
	Key    string
	Choice Choice
	// Value is the new content for Custom; Delete resolves to a deletion.
	Value  []byte
	Delete bool
	// ExpectRemote, when set, must equal the remote version the decision was
	// based on; otherwise the conflict changed and ErrConflictChanged is returned.
	ExpectRemote VersionVector
}

// Resolve settles a conflict as a new local version whose vector dominates
// both sides. It is written like an ordinary local write and replicated to the
// peer, whose copy of the conflict it supersedes.
func (r *Replicator) Resolve(ctx context.Context, res Resolution) error {
	for range maxAttempts {
		snap, err := r.store.Load(ctx, res.Key)
		if err != nil {
			return err
		}
		c := snap.Conflict
		if c == nil || snap.Meta == nil {
			return ErrNoConflict
		}
		if res.ExpectRemote != nil && Compare(res.ExpectRemote, c.Remote.VV) != Equal {
			return ErrConflictChanged
		}
		if !settled(snap) {
			if _, err := r.Observe(ctx, res.Key); err != nil {
				return err
			}
			continue
		}
		var value []byte
		var tombstone bool
		switch res.Choice {
		case KeepLocal:
			value, tombstone = snap.Value, !snap.Exists
		case TakeRemote:
			value, tombstone = c.Remote.Value, c.Remote.Tombstone
		case Custom:
			value, tombstone = res.Value, res.Delete
		default:
			return fmt.Errorf("site replication: unknown resolution choice %d", res.Choice)
		}
		if len(value) > maxValueBytes {
			return ErrNotReplicated
		}
		write := (tombstone && snap.Exists) || (!tombstone && (!snap.Exists || string(value) != string(snap.Value)))
		meta := Meta{VV: Merge(snap.Meta.VV, c.Remote.VV).Next(r.cfg.Site, 0), Origin: r.cfg.Site, Tombstone: tombstone,
			ModRev: snap.ModRev, UpdatedAtMS: r.nowMS()}
		if write {
			meta.Pending, meta.PendingDigest = true, Digest(value, tombstone)
		} else if tombstone {
			meta.ModRev = 0
		}
		ok, err := r.store.ResolveLocal(ctx, res.Key, snap, value, tombstone, meta, write)
		if err != nil {
			return err
		}
		if ok {
			r.enqueue(res.Key)
			r.event(EventConflictResolved, res.Key, "resolved at this site")
			return nil
		}
	}
	return ErrConflictChanged
}

// applyRank orders keys so that a resource's current pointer is written after
// the versions, work and audit records it points at: a reader at the receiving
// site then never follows the pointer into a version that has not arrived.
func applyRank(key string) int {
	if strings.HasSuffix(key, "/current") {
		return 1
	}
	return 0
}

func sortForApply(keys []string) {
	slices.SortStableFunc(keys, func(a, b string) int {
		if ra, rb := applyRank(a), applyRank(b); ra != rb {
			return ra - rb
		}
		return strings.Compare(a, b)
	})
}

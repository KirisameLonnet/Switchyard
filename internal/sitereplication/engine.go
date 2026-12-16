package sitereplication

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	maxAttempts   = 16
	maxValueBytes = 4 << 20
	pushBatch     = 64
	maxBatchBytes = 4 << 20
)

// Config configures a Replicator.
type Config struct {
	// Site is this site's identifier, taken from the serve configuration.
	Site string
	// Peer is the expected site identifier of the other site.
	Peer string
	// Root is the etcd root; rule patterns are relative to it.
	Root  string
	Rules []Rule
	Clock func() time.Time
	// OnEvent receives observable events; it must not block.
	OnEvent func(Event)
	// ReconcileInterval is the period of the full reconciliation while
	// connected (default 30s). RetryInterval is the reconnect backoff (5s).
	ReconcileInterval time.Duration
	RetryInterval     time.Duration
	// TombstoneRetention bounds how long a non-replicated deletion marker
	// is kept (default 7 days).
	// HeartbeatInterval is how often an idle connection is probed (default 5s),
	// so that a lost peer is noticed without waiting for the next change.
	HeartbeatInterval  time.Duration
	TombstoneRetention time.Duration
}

// Status is a snapshot of replication health.
type Status struct {
	Site, Peer          string
	Connected           bool
	LastContact         time.Time
	LastError           string
	ProtocolRefused     bool
	Pushed, Applied     uint64
	Duplicates          uint64
	Discarded           uint64
	Conflicts           uint64 // detected since start
	OpenConflicts       int    // recorded at the last check
	Reconciliations     uint64
	LocalWritesRecorded uint64
	QueuedKeys          int
}

// Replicator moves intent between this site and its peer.
type Replicator struct {
	cfg   Config
	store Store

	mu     sync.Mutex
	status Status
	queue  map[string]struct{}
	wake   chan struct{}
	warned map[string]struct{}
}

// New builds a Replicator. Rules default to IntentRules.
func New(cfg Config, store Store) (*Replicator, error) {
	if cfg.Site == "" || store == nil {
		return nil, errors.New("site replication requires a site id and a store")
	}
	if cfg.Peer == cfg.Site {
		return nil, errors.New("site replication peer must be another site")
	}
	if cfg.Rules == nil {
		cfg.Rules = IntentRules
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.ReconcileInterval <= 0 {
		cfg.ReconcileInterval = 30 * time.Second
	}
	if cfg.RetryInterval <= 0 {
		cfg.RetryInterval = 5 * time.Second
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = 5 * time.Second
	}
	if cfg.TombstoneRetention <= 0 {
		cfg.TombstoneRetention = 7 * 24 * time.Hour
	}
	return &Replicator{cfg: cfg, store: store, queue: map[string]struct{}{}, wake: make(chan struct{}, 1),
		warned: map[string]struct{}{}, status: Status{Site: cfg.Site, Peer: cfg.Peer}}, nil
}

// Status returns the current health snapshot.
func (r *Replicator) Status() Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.status
	s.QueuedKeys = len(r.queue)
	return s
}

func (r *Replicator) event(kind EventKind, key, detail string) {
	if r.cfg.OnEvent != nil {
		r.cfg.OnEvent(Event{Kind: kind, Key: key, Detail: detail, At: r.cfg.Clock()})
	}
}

func (r *Replicator) relative(key string) string {
	return strings.TrimPrefix(key, strings.TrimSuffix(r.cfg.Root, "/")+"/")
}

// ClassOf classifies an absolute key. Unplaced and undecided shapes are
// handled as Local and reported once each, never replicated.
func (r *Replicator) ClassOf(key string) Class {
	rel := r.relative(key)
	c := Classify(r.cfg.Rules, rel)
	if c.Unmatched || c.Undecided {
		shape := Shape(r.cfg.Rules, rel)
		r.mu.Lock()
		_, seen := r.warned[shape]
		if !seen {
			r.warned[shape] = struct{}{}
		}
		r.mu.Unlock()
		if !seen {
			kind := EventUndecidedKey
			if c.Unmatched {
				kind = EventUnclassifiedKey
			}
			r.event(kind, shape, "handled as site-local state and not replicated")
		}
	}
	return c.Class
}

func (r *Replicator) replicated(key string) bool { return r.ClassOf(key).Replicated() }

func (r *Replicator) enqueue(key string) {
	r.mu.Lock()
	r.queue[key] = struct{}{}
	r.mu.Unlock()
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

func (r *Replicator) nowMS() int64 { return r.cfg.Clock().UnixMilli() }

// settled reports whether the snapshot's object is accounted for by its sidecar.
func settled(s Snapshot) bool {
	m := s.Meta
	if s.Exists {
		return m != nil && !m.Tombstone && m.ModRev == s.ModRev
	}
	return m == nil || (m.Tombstone && m.ModRev == 0 && !m.Pending)
}

// Observe accounts for the current state of one key. A write that the
// replicator did not apply itself advances this site's version-vector
// component; a replicated write (recognized by the revision recorded for it)
// is left alone, which is what prevents echoes. It reports whether a new local
// version was recorded; that version is queued for the peer.
func (r *Replicator) Observe(ctx context.Context, key string) (bool, error) {
	class := r.ClassOf(key)
	if !class.Replicated() {
		return false, nil
	}
	for range maxAttempts {
		snap, err := r.store.Load(ctx, key)
		if err != nil {
			return false, err
		}
		m := snap.Meta
		if snap.Exists {
			if settled(snap) {
				return false, nil
			}
			if m != nil && m.Pending && m.PendingDigest == Digest(snap.Value, false) {
				settle := *m
				settle.ModRev, settle.Pending, settle.PendingDigest = snap.ModRev, false, ""
				ok, err := r.store.SaveMeta(ctx, key, snap, settle)
				if err != nil {
					return false, err
				}
				if ok {
					return false, nil
				}
				continue
			}
			next := Meta{Origin: r.cfg.Site, ModRev: snap.ModRev, UpdatedAtMS: r.nowMS()}
			if m == nil {
				next.VV = VersionVector{}.Next(r.cfg.Site, uint64(r.nowMS()))
			} else {
				next.VV = m.VV.Next(r.cfg.Site, 0)
			}
			ok, err := r.store.SaveMeta(ctx, key, snap, next)
			if err != nil {
				return false, err
			}
			if ok {
				r.mu.Lock()
				r.status.LocalWritesRecorded++
				r.mu.Unlock()
				r.enqueue(key)
				return true, nil
			}
			continue
		}
		// The object is absent.
		if m == nil || settled(snap) {
			return false, nil
		}
		if m.Tombstone { // a pending replicated delete is now visible
			settle := *m
			settle.ModRev, settle.Pending, settle.PendingDigest = 0, false, ""
			ok, err := r.store.SaveMeta(ctx, key, snap, settle)
			if err != nil {
				return false, err
			}
			if ok {
				return false, nil
			}
			continue
		}
		next := Meta{Origin: r.cfg.Site, Tombstone: true, ModRev: 0, UpdatedAtMS: r.nowMS()}
		if class == Append {
			// Retention pruning of append records is each site's own policy; the
			// version is unchanged and the deletion is not replicated.
			next.VV, next.Origin, next.LocalOnly = m.VV.Clone(), m.Origin, true
		} else {
			next.VV = m.VV.Next(r.cfg.Site, 0)
		}
		ok, err := r.store.SaveMeta(ctx, key, snap, next)
		if err != nil {
			return false, err
		}
		if ok {
			if class != Append {
				r.enqueue(key)
			}
			return !next.LocalOnly, nil
		}
	}
	return false, fmt.Errorf("site replication: key %q kept changing", key)
}

// Receive applies one entry pushed by the peer.
func (r *Replicator) Receive(ctx context.Context, e Entry) (Outcome, error) {
	if len(e.VV) == 0 || len(e.Value) > maxValueBytes || !r.replicated(e.Key) {
		return Rejected, nil
	}
	for range maxAttempts {
		snap, err := r.store.Load(ctx, e.Key)
		if err != nil {
			return Rejected, err
		}
		if !settled(snap) {
			// A local write nobody has recorded yet must be versioned first, or
			// applying the peer's version would overwrite it unseen.
			if _, err := r.Observe(ctx, e.Key); err != nil {
				return Rejected, err
			}
			continue
		}
		var local VersionVector
		if snap.Meta != nil {
			local = snap.Meta.VV
		}
		switch Compare(e.VV, local) {
		case Equal:
			return Duplicate, nil
		case Dominated:
			r.enqueue(e.Key) // the peer is behind; bring it up
			return Discarded, nil
		case Dominates:
			ok, err := r.adopt(ctx, snap, e)
			if err != nil {
				return Rejected, err
			}
			if ok {
				return Applied, nil
			}
		case Concurrent:
			outcome, retry, err := r.concurrent(ctx, snap, e)
			if err != nil {
				return Rejected, err
			}
			if !retry {
				return outcome, nil
			}
		}
	}
	return Rejected, fmt.Errorf("site replication: key %q kept changing", e.Key)
}

// adopt writes the dominating entry. It reports false when a concurrent change
// of the key made the preconditions fail, so the caller starts over.
func (r *Replicator) adopt(ctx context.Context, snap Snapshot, e Entry) (bool, error) {
	meta := Meta{VV: e.VV.Clone(), Origin: e.Origin, Tombstone: e.Tombstone, UpdatedAtMS: r.nowMS(), ModRev: snap.ModRev}
	write := true
	switch {
	case e.Tombstone && !snap.Exists:
		meta.ModRev, write = 0, false
		if snap.Meta == nil {
			// A tombstone for a key this site never held or already reclaimed:
			// nothing to remember, only to acknowledge.
			return true, nil
		}
	case e.Tombstone:
		meta.ModRev, meta.Pending, meta.PendingDigest = snap.ModRev, true, Digest(nil, true)
	case snap.Exists && bytes.Equal(snap.Value, e.Value):
		write = false // identical content: adopt the version, create no object revision
	default:
		meta.Pending, meta.PendingDigest = true, Digest(e.Value, false)
	}
	ok, err := r.store.ApplyRemote(ctx, e.Key, snap, e, meta, write)
	if ok {
		r.mu.Lock()
		r.status.Applied++
		r.mu.Unlock()
		if snap.Conflict != nil {
			r.event(EventConflictResolved, e.Key, "superseded by a dominating version from "+e.Origin)
		}
	}
	return ok, err
}

// concurrent handles a version that neither dominates nor is dominated.
func (r *Replicator) concurrent(ctx context.Context, snap Snapshot, e Entry) (Outcome, bool, error) {
	local := snap.Meta
	sameContent := local.Tombstone == e.Tombstone && (e.Tombstone || (snap.Exists && bytes.Equal(snap.Value, e.Value)))
	if sameContent {
		// Both sites reached the same content independently: converge on the
		// merged vector without reporting a conflict.
		merged := *local
		merged.VV = Merge(local.VV, e.VV)
		merged.UpdatedAtMS = r.nowMS()
		ok, err := r.store.ApplyRemote(ctx, e.Key, snap, Entry{Key: e.Key, Value: e.Value, VV: merged.VV, Origin: local.Origin, Tombstone: e.Tombstone}, merged, false)
		return Applied, !ok, err
	}
	if c := snap.Conflict; c != nil {
		switch Compare(e.VV, c.Remote.VV) {
		case Equal, Dominated:
			return Conflicted, false, nil
		}
	}
	conflict := Conflict{Key: e.Key, RemoteSite: e.Origin, DetectedAtMS: r.nowMS(), LocalModRev: snap.ModRev, Class: r.ClassOf(e.Key).String(),
		Local:  Version{Value: append([]byte(nil), snap.Value...), VV: local.VV.Clone(), Origin: local.Origin, Tombstone: local.Tombstone},
		Remote: Version{Value: append([]byte(nil), e.Value...), VV: e.VV.Clone(), Origin: e.Origin, Tombstone: e.Tombstone}}
	ok, err := r.store.SaveConflict(ctx, e.Key, snap, conflict)
	if err != nil || !ok {
		return Rejected, !ok && err == nil, err
	}
	r.mu.Lock()
	r.status.Conflicts++
	r.mu.Unlock()
	if snap.Conflict == nil {
		r.event(EventConflictDetected, e.Key, "concurrent change at both sites; this site keeps its own version")
	}
	return Conflicted, false, nil
}

// entryFor builds the entry to send for a key from its recorded state. It
// reports false when there is nothing to send.
func (r *Replicator) entryFor(ctx context.Context, key string) (Entry, bool, error) {
	if !r.replicated(key) {
		return Entry{}, false, nil
	}
	for range maxAttempts {
		snap, err := r.store.Load(ctx, key)
		if err != nil {
			return Entry{}, false, err
		}
		if !settled(snap) {
			if _, err := r.Observe(ctx, key); err != nil {
				return Entry{}, false, err
			}
			continue
		}
		m := snap.Meta
		if m == nil || m.LocalOnly {
			return Entry{}, false, nil
		}
		return Entry{Key: key, Value: append([]byte(nil), snap.Value...), VV: m.VV.Clone(), Origin: m.Origin, Tombstone: m.Tombstone}, true, nil
	}
	return Entry{}, false, fmt.Errorf("site replication: key %q kept changing", key)
}

// Summary lists every replicated key's version for reconciliation.
func (r *Replicator) Summary(ctx context.Context) ([]SummaryEntry, error) {
	metas, err := r.store.ListMeta(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]SummaryEntry, 0, len(metas))
	for key, m := range metas {
		out = append(out, SummaryEntry{Key: key, VV: m.VV, Tombstone: m.Tombstone, Origin: m.Origin})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

// Fetch returns current entries for keys, as the server side of a pull.
func (r *Replicator) Fetch(ctx context.Context, keys []string) ([]Entry, error) {
	var out []Entry
	for _, key := range keys {
		e, ok, err := r.entryFor(ctx, key)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, e)
		}
	}
	return out, nil
}

// Hello answers the handshake.
func (r *Replicator) Hello(local Hello) (Hello, error) {
	mine := Hello{Site: r.cfg.Site, Protocol: ProtocolVersion}
	if local.Protocol != ProtocolVersion {
		r.mu.Lock()
		r.status.ProtocolRefused = true
		r.mu.Unlock()
		r.event(EventProtocolRefused, "", fmt.Sprintf("peer protocol %d, local %d", local.Protocol, ProtocolVersion))
		return mine, ErrIncompatibleProtocol
	}
	if r.cfg.Peer != "" && local.Site != r.cfg.Peer {
		return mine, ErrWrongPeer
	}
	return mine, nil
}

// Receiver exposes the server side of the protocol to a transport.
type Receiver struct{ r *Replicator }

// Receiver returns the server side handle.
func (r *Replicator) Receiver() *Receiver { return &Receiver{r: r} }

// Hello implements the handshake.
func (s *Receiver) Hello(local Hello) (Hello, error) { return s.r.Hello(local) }

// Push applies entries and returns one result per entry.
func (s *Receiver) Push(ctx context.Context, entries []Entry) ([]Result, error) {
	out := make([]Result, 0, len(entries))
	for _, e := range entries {
		outcome, err := s.r.Receive(ctx, e)
		if err != nil {
			return out, err
		}
		out = append(out, Result{Key: e.Key, Outcome: outcome})
		s.r.countOutcome(outcome)
	}
	return out, nil
}

// Summary implements the summary exchange.
func (s *Receiver) Summary(ctx context.Context) ([]SummaryEntry, error) { return s.r.Summary(ctx) }

// Fetch implements the pull.
func (s *Receiver) Fetch(ctx context.Context, keys []string) ([]Entry, error) {
	return s.r.Fetch(ctx, keys)
}

func (r *Replicator) countOutcome(o Outcome) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch o {
	case Duplicate:
		r.status.Duplicates++
	case Discarded:
		r.status.Discarded++
	}
}

// LoopbackPeer lets one Replicator call another in-process, as tests and the
// single-binary integration do.
type LoopbackPeer struct {
	Local  Hello
	Remote *Receiver
}

func (p LoopbackPeer) Hello(_ context.Context, h Hello) (Hello, error) { return p.Remote.Hello(h) }
func (p LoopbackPeer) Push(ctx context.Context, e []Entry) ([]Result, error) {
	return p.Remote.Push(ctx, e)
}
func (p LoopbackPeer) Summary(ctx context.Context) ([]SummaryEntry, error) {
	return p.Remote.Summary(ctx)
}
func (p LoopbackPeer) Fetch(ctx context.Context, k []string) ([]Entry, error) {
	return p.Remote.Fetch(ctx, k)
}

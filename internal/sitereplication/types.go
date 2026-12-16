package sitereplication

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"
)

// ProtocolVersion is the replication protocol version. Two sites speak only
// when their versions are equal; a mismatch is refused and reported.
const ProtocolVersion uint32 = 1

var (
	// ErrIncompatibleProtocol reports a peer with another protocol version.
	ErrIncompatibleProtocol = errors.New("site replication protocol version is not compatible")
	// ErrWrongPeer reports a peer that identifies as an unexpected site.
	ErrWrongPeer = errors.New("site replication peer identifies as an unexpected site")
	// ErrNotReplicated reports a key whose class never crosses between sites.
	ErrNotReplicated = errors.New("key is not replicated between sites")
	// ErrNoConflict reports a resolution for a key that has no recorded conflict.
	ErrNoConflict = errors.New("no conflict is recorded for the key")
	// ErrConflictChanged reports that the conflict changed while it was being resolved.
	ErrConflictChanged = errors.New("conflict changed while it was resolved")
)

// Meta is the sidecar record of one replicated key. The object itself stays
// exactly as the application wrote it; everything replication needs lives here.
type Meta struct {
	VV     VersionVector `json:"vv"`
	Origin string        `json:"origin"`
	// ModRev is the object mod_revision the replicator last accounted for. An
	// object whose mod_revision differs holds a write nobody has recorded yet,
	// which is by definition a local write. It is 0 while the key is deleted.
	ModRev    int64 `json:"modRev"`
	Tombstone bool  `json:"tombstone,omitempty"`
	// LocalOnly marks a deletion that is not replicated: retention pruning of
	// append records is each site's own policy. Its vector is not advanced.
	LocalOnly bool `json:"localOnly,omitempty"`
	// Pending is set by the transaction that applies a replicated change,
	// because the transaction cannot know the revision it will commit at. The
	// first event that matches PendingDigest settles ModRev and clears it.
	Pending       bool     `json:"pending,omitempty"`
	PendingDigest string   `json:"pendingDigest,omitempty"`
	Acked         []string `json:"acked,omitempty"`
	UpdatedAtMS   int64    `json:"updatedAtMs"`
}

// Digest is the content digest used in pending markers and equality checks.
func Digest(value []byte, tombstone bool) string {
	if tombstone {
		return "-"
	}
	sum := sha256.Sum256(value)
	return hex.EncodeToString(sum[:])
}

// Entry is one replicated version of a key.
type Entry struct {
	Key       string
	Value     []byte
	VV        VersionVector
	Origin    string
	Tombstone bool
}

// SummaryEntry is what reconciliation exchanges for each key.
type SummaryEntry struct {
	Key       string
	VV        VersionVector
	Tombstone bool
	Origin    string
}

// Outcome is the receiving site's verdict on one pushed entry.
type Outcome uint8

const (
	// Applied means the entry dominated and was written.
	Applied Outcome = iota
	// Duplicate means the receiver already holds exactly this version.
	Duplicate
	// Discarded means the receiver holds a version that dominates the entry.
	Discarded
	// Conflicted means the versions are concurrent; both are kept in the
	// conflict area and the receiver's object is unchanged.
	Conflicted
	// Rejected means the entry was invalid for the receiver.
	Rejected
)

func (o Outcome) String() string {
	return [...]string{"applied", "duplicate", "discarded", "conflicted", "rejected"}[o]
}

// Result pairs an entry's key with its outcome.
type Result struct {
	Key     string
	Outcome Outcome
}

// Version is one side of a conflict.
type Version struct {
	Value     []byte        `json:"value,omitempty"`
	VV        VersionVector `json:"vv"`
	Origin    string        `json:"origin"`
	Tombstone bool          `json:"tombstone,omitempty"`
}

// Conflict records both versions of a key that was changed concurrently at the
// two sites. The object keeps the local version until a resolution is written.
type Conflict struct {
	Key           string  `json:"key"`
	Local         Version `json:"local"`
	Remote        Version `json:"remote"`
	DetectedAtMS  int64   `json:"detectedAtMs"`
	LocalModRev   int64   `json:"localModRev"`
	RemoteSite    string  `json:"remoteSite"`
	Class         string  `json:"class"`
	ResolutionTip string  `json:"resolutionTip,omitempty"`
}

// Snapshot is the object and its sidecar read in one transaction.
type Snapshot struct {
	Exists bool
	Value  []byte
	ModRev int64
	Meta   *Meta
	// MetaRev is the sidecar's mod_revision, 0 when it does not exist.
	MetaRev int64
	// Conflict is the recorded conflict, nil if none. ConflictRev is its mod_revision.
	Conflict    *Conflict
	ConflictRev int64
}

// Store is the transactional storage the replicator runs on. Every mutating
// method must be conditional on the snapshot it was derived from, so that a
// concurrent local write or a concurrent replicator step makes it fail with
// ok == false rather than overwrite.
type Store interface {
	// Load reads the object, sidecar and conflict of one key atomically.
	Load(ctx context.Context, key string) (Snapshot, error)
	// SaveMeta replaces the sidecar. It fails (ok=false) if the sidecar or the
	// object changed since the snapshot.
	SaveMeta(ctx context.Context, key string, from Snapshot, meta Meta) (ok bool, err error)
	// DropMeta removes a sidecar (tombstone reclamation).
	DropMeta(ctx context.Context, key string, from Snapshot) (ok bool, err error)
	// ApplyRemote writes the remote value (or deletes the object for a
	// tombstone) together with the sidecar, and removes the key's conflict
	// record, in one transaction that requires the object and sidecar to be
	// unchanged since the snapshot.
	// With write == false only the sidecar is replaced: the object already holds
	// the content, so no object revision is created.
	ApplyRemote(ctx context.Context, key string, from Snapshot, entry Entry, meta Meta, write bool) (ok bool, err error)
	// SaveConflict stores the conflict if the object and sidecar are unchanged.
	SaveConflict(ctx context.Context, key string, from Snapshot, conflict Conflict) (ok bool, err error)
	// ResolveLocal writes a resolution as an ordinary local write: the object
	// receives value (or is deleted) with the sidecar already advanced and the
	// conflict removed, atomically.
	ResolveLocal(ctx context.Context, key string, from Snapshot, value []byte, tombstone bool, meta Meta, write bool) (ok bool, err error)
	// ListConflicts returns every recorded conflict.
	ListConflicts(ctx context.Context) ([]Conflict, error)
	// ListMeta returns every sidecar.
	ListMeta(ctx context.Context) (map[string]Meta, error)
	// ListObjects returns the keys of existing replicable objects together with
	// the revision of the read, so that a watch can continue from it.
	ListObjects(ctx context.Context, include func(key string) bool) (keys []string, revision int64, err error)
	// Watch delivers the keys written or deleted after revision. The channel is
	// closed when the watch can no longer be trusted (compaction, disconnect);
	// the caller then rescans.
	Watch(ctx context.Context, afterRevision int64) <-chan WatchEvent
}

// WatchEvent names a changed key or reports that the stream is broken.
type WatchEvent struct {
	Key      string
	Revision int64
	Err      error
}

// Peer is the other site as seen by the local replicator.
type Peer interface {
	// Hello exchanges site id and protocol version.
	Hello(ctx context.Context, local Hello) (Hello, error)
	// Push delivers local entries and returns one result per entry.
	Push(ctx context.Context, entries []Entry) ([]Result, error)
	// Summary lists every replicated key the peer knows.
	Summary(ctx context.Context) ([]SummaryEntry, error)
	// Fetch returns the peer's current entries for keys.
	Fetch(ctx context.Context, keys []string) ([]Entry, error)
}

// Hello is the handshake message.
type Hello struct {
	Site     string
	Protocol uint32
}

// EventKind names an observable replication event.
type EventKind string

const (
	EventPeerConnected      EventKind = "peer_connected"
	EventPeerUnreachable    EventKind = "peer_unreachable"
	EventReplicationStalled EventKind = "replication_interrupted"
	EventProtocolRefused    EventKind = "protocol_incompatible"
	EventConflictDetected   EventKind = "conflict_detected"
	EventConflictResolved   EventKind = "conflict_resolved"
	EventUnclassifiedKey    EventKind = "unclassified_key"
	EventUndecidedKey       EventKind = "undecided_key"
	EventReconciled         EventKind = "reconciled"
)

// Event is reported to the configured sink; alert delivery is built on it by
// another component.
type Event struct {
	Kind   EventKind
	Key    string
	Detail string
	At     time.Time
}

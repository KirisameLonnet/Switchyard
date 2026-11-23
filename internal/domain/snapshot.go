package domain

// SnapshotKind identifies one required input category to the compiler.
type SnapshotKind string

const (
	SnapshotIntent       SnapshotKind = "intent"
	SnapshotInventory    SnapshotKind = "inventory"
	SnapshotCapabilities SnapshotKind = "capabilities"
	SnapshotSources      SnapshotKind = "sources"
)

// Snapshot contains caller-frozen content and its claimed version and SHA-256
// digest. Content must not be modified while it is being inspected.
type Snapshot struct {
	Kind    SnapshotKind
	Version string
	Digest  string
	Content []byte
}

// SnapshotRef identifies input content without retaining the caller's bytes.
type SnapshotRef struct {
	Kind    SnapshotKind
	Version string
	Digest  string
}

// SnapshotManifest is an ordered set of input references and a compiler
// version. It is not a compilation result or an installable plan.
type SnapshotManifest struct {
	CompilerVersion string
	Snapshots       []SnapshotRef
}

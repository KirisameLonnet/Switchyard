package domain

import "time"

// ObservationBoot identifies a tenant-scoped node boot. Generation is a
// monotonically increasing boot generation assigned by a trusted external
// authority, not inferred from BootID, message arrival, or wall-clock time.
type ObservationBoot struct {
	TenantID   string
	NodeID     string
	BootID     string
	Generation uint64
}

// ObservationHeader contains the metadata of an observation. Boot.Generation
// must be bound to the sender by the caller's authenticated ingestion layer.
// ContentVerified must reflect actual integrity verification by that layer.
type ObservationHeader struct {
	Boot            ObservationBoot
	Sequence        uint64
	SnapshotHash    string
	ObservedAt      time.Time
	Source          string
	FullSnapshot    bool
	ContentVerified bool
}

// ObservationWatermark describes the last atomically accepted full snapshot.
type ObservationWatermark struct {
	Boot         ObservationBoot
	Sequence     uint64
	SnapshotHash string
}

// VerifiedObservationBoot is the trusted current boot read from an external
// authority, together with its version. Revision must identify that exact
// authority state and must not be reused for a different state.
type VerifiedObservationBoot struct {
	Boot     ObservationBoot
	Revision uint64
}

// ObservationPreconditions must be checked in the same transaction that
// writes an accepted snapshot and its watermark. WatermarkRevision zero means
// the watermark must still be absent; BootRevision must match the authoritative
// current boot state. Revisions must not be reused for different states.
type ObservationPreconditions struct {
	BootRevision      uint64
	WatermarkRevision uint64
}

type ObservationDisposition string

const (
	ObservationAccept         ObservationDisposition = "accept"
	ObservationDuplicate      ObservationDisposition = "duplicate"
	ObservationStale          ObservationDisposition = "stale"
	ObservationConflict       ObservationDisposition = "conflict"
	ObservationResyncRequired ObservationDisposition = "resync-required"
)

// ObservationAssessment only proposes a watermark. Next and Preconditions
// are set solely for acceptance; callers must check both conditions and commit
// the snapshot and watermark together in one transaction.
type ObservationAssessment struct {
	Disposition   ObservationDisposition
	Next          *ObservationWatermark
	Preconditions *ObservationPreconditions
}

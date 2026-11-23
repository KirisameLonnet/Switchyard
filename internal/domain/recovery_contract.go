package domain

// RecoveryIdentity scopes one recovery. Epoch IDs must never be reused by the
// independent authority; equality checks alone do not establish uniqueness.
type RecoveryIdentity struct {
	TenantID, RecoveryID, AuthorityID string
	PreviousEpoch, NextEpoch          string
}

// RecoveryProof is an opaque caller-supplied evidence reference, not proof of
// authenticity, isolation, exclusivity, completeness or persistence. The
// caller must verify the referenced evidence and its issuer for the stage.
// PreviousDigest references the preceding stage’s claimed evidence digest;
// it does not authenticate that evidence or its source.
type RecoveryProof struct {
	Issuer, RecordID, Digest, PreviousDigest string
	Revision                                 uint64
}

// RecoveryHead identifies a state of an independently trusted, non-rollback
// recovery authority. Revision must never be reused for a different head.
// A mirror stored only in the recovered database is not such an authority.
type RecoveryHead struct {
	AuthorityID, Epoch, Digest string
	Revision                   uint64
}

type RecoveryHistoryState string

const (
	RecoveryHistoryComplete RecoveryHistoryState = "complete"
	RecoveryHistoryUnknown  RecoveryHistoryState = "unknown"
)

// RecoveryReconciliation records references to externally verified snapshots.
// Complete history requires coverage of all prior idempotency outcomes; absence
// of a key in a restored backup alone cannot establish it never committed.
type RecoveryReconciliation struct {
	IntentDigest, AuthorizationDigest, PolicyDigest string
	HistoryState                                    RecoveryHistoryState
	HistoryDigest, NodeManifestDigest               string
}

type RecoveryEventKind string

const (
	RecoveryIsolated      RecoveryEventKind = "writers-isolated"
	RecoveryFenceClosed   RecoveryEventKind = "fence-closed"
	RecoveryHeadAdvanced  RecoveryEventKind = "head-advanced"
	RecoveryReconciled    RecoveryEventKind = "reconciled"
	RecoveryNodesVerified RecoveryEventKind = "nodes-verified"
	RecoveryPrepareOpen   RecoveryEventKind = "prepare-open"
)

// RecoveryEvent describes an assertion; none of its fields is authenticated by
// the pure state machine. Stage-specific fields must all be otherwise empty.
type RecoveryEvent struct {
	Identity                    RecoveryIdentity
	Kind                        RecoveryEventKind
	Proof                       RecoveryProof
	HeadBefore, HeadAfter       RecoveryHead
	Reconciliation              RecoveryReconciliation
	ConfirmedNodeManifestDigest string
}

type RecoveryPhase string

const (
	RecoveryPending            RecoveryPhase = "pending"
	RecoveryWritersIsolated    RecoveryPhase = "writers-isolated"
	RecoveryClosed             RecoveryPhase = "fence-closed"
	RecoveryNewHead            RecoveryPhase = "head-advanced"
	RecoveryStateReconciled    RecoveryPhase = "reconciled"
	RecoveryNodesChecked       RecoveryPhase = "nodes-verified"
	RecoveryActivationProposed RecoveryPhase = "activation-proposed"
)

// RecoveryState is a caller-supplied snapshot. RecordDigests form a deterministic
// content chain over all event fields. This detects internal inconsistencies
// only: anyone able to rewrite the entire log can recompute every digest. It
// neither authenticates evidence nor provides a durable, rollback-safe anchor.
type RecoveryState struct {
	Identity      RecoveryIdentity
	Phase         RecoveryPhase
	Count         uint8
	Events        [6]RecoveryEvent
	RecordDigests [6]string
}

// RecoveryProposal is a candidate transition, not permission to write or
// evidence that a fence or node has changed. Before and all referenced fence,
// independent-head and authenticated evidence states must be checked under a
// single atomic/equivalent exclusion boundary, including for an exact replay.
// Old writers must be physically/logically denied access throughout recovery.
// If that cannot be established, neither this proposal nor a mirror epoch
// enables production writes or replays.
type RecoveryProposal struct {
	Before, After   RecoveryState
	AlreadyRecorded bool
}

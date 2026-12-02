package domain

const (
	AuthOperationInventoryRead            = "inventory.get-subject"
	AuthOperationInventoryObservationRead = "inventory.get-observation"
	AuthOperationIntentRead               = "intent.get-current"
	AuthOperationWorkRead                 = "operation.get-commit-work"
	AuthOperationArtifactRead             = "operation.get-commit-work-artifact"
	AuthOperationWorkList                 = "operation.list-commit-work"
	AuthOperationTenantManage             = "manage-tenant"
)

// AuthFencePhase is the persisted tenant authorization fence phase.
// Only active permits authorization use; both other phases remain closed.
type AuthFencePhase string

const (
	AuthFenceActive          AuthFencePhase = "active"
	AuthFenceTransition      AuthFencePhase = "transition"
	AuthFenceAppliedVerified AuthFencePhase = "applied-verified"
)

// AuthSnapshot identifies a caller-verified authorization state and policy.
// PGRevision is a nonzero tenant-scoped logical revision, advanced atomically
// with authorization changes and never reused. StateDigest must cover every
// authorization fact and policy dependency.
type AuthSnapshot struct {
	PGRevision    uint64
	StateDigest   string
	PolicyVersion string
	PolicyDigest  string
}

// AuthFenceOperation identifies an immutable, durably prepared change.
// Its ID must never be reused for a different change within this tenant.
type AuthFenceOperation struct {
	ID                  string
	ChangeDigest        string
	BaseGeneration      uint64
	BaseSnapshot        AuthSnapshot
	PreparationRevision uint64
}

// AuthPreparedChange is a caller-verified, durably prepared immutable change.
// The caller must enforce historical operation ID uniqueness in its ledger.
type AuthPreparedChange struct {
	TenantID       string
	AuthorityEpoch string
	Operation      AuthFenceOperation
	Verified       bool
}

// AuthFence retains the last operation after activation to support a retry of
// that operation. A separate durable ledger must cover all older operations.
type AuthFence struct {
	TenantID       string
	AuthorityEpoch string
	Generation     uint64
	Phase          AuthFencePhase
	Snapshot       AuthSnapshot
	Operation      AuthFenceOperation
}

// ObservedAuthFence and TrustedAuthEpoch are read from trusted, consistent
// authorities. Their revisions identify exact states and must never be reused.
// The epoch authority must be independent of restorable backups and prevent
// old controllers and credentials from writing after recovery.
type ObservedAuthFence struct {
	Fence    AuthFence
	Revision uint64
}

type TrustedAuthEpoch struct {
	TenantID string
	Epoch    string
	Revision uint64
}

// AuthAppliedEvidence is a caller-verified observation of the atomic
// PostgreSQL application of one immutable operation. Verified must only be
// set after integrity, operation, scope, revision, state and policy checks.
type AuthAppliedEvidence struct {
	TenantID       string
	AuthorityEpoch string
	Generation     uint64
	Operation      AuthFenceOperation
	Snapshot       AuthSnapshot
	Verified       bool
}

// AuthDecisionEvidence is a caller-verified allow decision based on exactly
// the snapshot and generation shown here, not an authentication credential.
type AuthDecisionEvidence struct {
	TenantID       string
	ActorID        string
	ResourceID     string
	Operation      string
	AuthorityEpoch string
	Generation     uint64
	Snapshot       AuthSnapshot
	Verified       bool
	Allowed        bool
}

// AuthUseRequest is the authenticated and scoped request being authorized.
// The caller must bind ActorID to the authenticated principal.
type AuthUseRequest struct {
	TenantID   string
	ActorID    string
	ResourceID string
	Operation  string
}

// AuthFencePreconditions are comparisons required in the same authority
// transaction as an action or idempotent result read. EpochRevision denotes
// an externally controlled non-reused authority generation, not a wall clock.
type AuthFencePreconditions struct {
	TenantID       string
	AuthorityEpoch string
	FenceRevision  uint64
	EpochRevision  uint64
}

type AuthFenceDisposition string

const (
	AuthFenceAdvance           AuthFenceDisposition = "advance"
	AuthFenceAlreadyTransition AuthFenceDisposition = "already-transition"
	AuthFenceAlreadyVerified   AuthFenceDisposition = "already-verified"
	AuthFenceAlreadyActive     AuthFenceDisposition = "already-active"
)

// AuthFenceProposal contains a proposed Next only for advance. Preconditions
// are also required before relying on an already-* result.
type AuthFenceProposal struct {
	Disposition   AuthFenceDisposition
	Next          *AuthFence
	Preconditions AuthFencePreconditions
}

package domain

// NodeOperationPhase describes one node's installation progress. It is not a
// network observation or a persisted watermark.
type NodeOperationPhase string

const (
	NodeOperationQueued     NodeOperationPhase = "queued"
	NodeOperationPreparing  NodeOperationPhase = "preparing"
	NodeOperationPrepared   NodeOperationPhase = "prepared"
	NodeOperationActivating NodeOperationPhase = "activating"
	NodeOperationVerifying  NodeOperationPhase = "verifying"
	NodeOperationConfirmed  NodeOperationPhase = "confirmed"
	NodeOperationFailed     NodeOperationPhase = "failed"
	NodeOperationUncertain  NodeOperationPhase = "uncertain"
	NodeOperationConflicted NodeOperationPhase = "conflicted"
)

// NodeOperationIdentity is the immutable scope and fence of one operation.
// An independent authority must enforce operation-ID uniqueness and bind the
// plan to an authenticated node and authorization before execution.
type NodeOperationIdentity struct {
	TenantID                string
	NodeID                  string
	OperationID             string
	AuthorityEpoch          string
	NodeFence               uint64
	TargetRevision          uint64
	ExpectedCurrentRevision uint64
	PlanHash                string
}

// NodeOperation is a supplied snapshot, not evidence of persisted state. A
// confirmed operation stores a verification receipt digest for exact replay.
type NodeOperation struct {
	Identity           NodeOperationIdentity
	Phase              NodeOperationPhase
	VerificationDigest string
}

type NodeOperationEventKind string

const (
	NodeStartPreparing  NodeOperationEventKind = "start-preparing"
	NodePrepared        NodeOperationEventKind = "prepared"
	NodeStartActivating NodeOperationEventKind = "start-activating"
	NodeActivated       NodeOperationEventKind = "activated"
	NodeVerified        NodeOperationEventKind = "verified"
	NodePrepareFailed   NodeOperationEventKind = "prepare-failed"
	NodeOutcomeUnknown  NodeOperationEventKind = "outcome-unknown"
	NodeConflict        NodeOperationEventKind = "conflict"
)

// NodeOperationEvent is a claim supplied by the caller. VerificationDigest
// is required only for NodeVerified; it is not verified by the state machine.
type NodeOperationEvent struct {
	Identity           NodeOperationIdentity
	Kind               NodeOperationEventKind
	VerificationDigest string
}

// NodeOperationProposal must be applied, if at all, with an atomic compare
// against the exact Before record and the independent authority/fence state.
// AlreadyConfirmed is only a matching candidate replay, not proof of a valid
// receipt, a durable result, or current authorization.
type NodeOperationProposal struct {
	Before           NodeOperation
	After            NodeOperation
	AlreadyConfirmed bool
}

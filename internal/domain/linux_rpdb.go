package domain

type LinuxRPDBSelector string

const (
	LinuxRPDBAny  LinuxRPDBSelector = "any"
	LinuxRPDBMark LinuxRPDBSelector = "mark"
)

type LinuxRPDBAction string

const (
	LinuxRPDBLookup      LinuxRPDBAction = "lookup"
	LinuxRPDBUnreachable LinuxRPDBAction = "unreachable"
	LinuxRPDBProhibit    LinuxRPDBAction = "prohibit"
)

// LinuxRPDBRule models only any and mark-only selectors and three actions.
// Any additional selector, inversion, goto, suppress or unsupported action must
// be represented as Unsupported and cannot be silently discarded by a parser.
// SourceID and ownership are caller-verified assertions, not proof.
type LinuxRPDBRule struct {
	Priority            uint32
	Selector            LinuxRPDBSelector
	MarkValue, MarkMask uint32
	Action              LinuxRPDBAction
	Table               uint32
	Unsupported         bool
	SourceID            string
	Owner               LinuxObservedOwner
	TenantID, LeaseID   string
}

// LinuxRPDBInput is one address family's caller-frozen, complete RPDB and
// resource evidence in one node/network namespace. Rules, leases and observed
// entries must not be concurrently modified. The caller must authenticate,
// bind and verify the bytes, completeness, consistency, scope and freshness
// of all snapshots; boolean flags and digests alone do not establish them.
type LinuxRPDBInput struct {
	TenantID                                                  string
	Scope                                                     LinuxResourceScope
	Family                                                    LinuxResourceFamily
	MarkValue, MarkMask                                       uint32
	Table, LookupPriority, TerminalPriority                   uint32
	MarkLeaseID, TableLeaseID, LookupLeaseID, TerminalLeaseID string
	RuleEvidence                                              LinuxResourceEvidence
	LeaseEvidence                                             LinuxResourceEvidence
	ObservationEvidence                                       LinuxResourceEvidence
	Consistent                                                bool
	Rules                                                     []LinuxRPDBRule
	Leases                                                    []LinuxResourceLease
	Observed                                                  []LinuxObservedResource
}

type LinuxRPDBStatus string

const (
	LinuxRPDBPatternObserved LinuxRPDBStatus = "pattern-observed"
	LinuxRPDBUnknown         LinuxRPDBStatus = "unknown"
	LinuxRPDBConflict        LinuxRPDBStatus = "ownership-conflict"
)

// LinuxRPDBResult describes the supplied snapshot only. PatternObserved is not
// an installable plan or proof of kernel behavior, classification, ownership
// persistence, route health, lack of leakage, or permission to execute.
type LinuxRPDBResult struct {
	Status      LinuxRPDBStatus
	Diagnostics []string
}

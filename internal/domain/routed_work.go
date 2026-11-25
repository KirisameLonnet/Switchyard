package domain

// RoutedInstallPhase reports durable evidence for a release. A confirmed
// observation proves a recorded installation at a point in time.
type RoutedInstallPhase uint8

const (
	RoutedInstallUnknown RoutedInstallPhase = iota
	RoutedInstallAwaiting
	RoutedInstallPartial
	RoutedInstallConfirmed
	RoutedInstallSuperseded
	RoutedInstallConflicted
)

type RoutedNodeStatus struct {
	NodeID            string
	NamespaceID       string
	Phase             RoutedInstallPhase
	ConfirmedRevision uint64
	ObservedDigest    string
	ConflictReason    string
}

type RoutedWorkStatus struct {
	Phase           RoutedInstallPhase
	DesiredRevision uint64
	Nodes           []RoutedNodeStatus
}

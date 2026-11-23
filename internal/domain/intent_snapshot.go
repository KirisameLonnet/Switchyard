package domain

// IntentAnalysis is the result of decoding and expanding a restricted internal
// intent snapshot. Input identifies the exact verified bytes. This result is
// neither a path validation nor an installable plan and has no PlanHash.
type IntentAnalysis struct {
	SchemaVersion string
	Input         SnapshotRef
	Resolved      ResolvedPolicy
}

package domain

// SubjectScope identifies the tenant, node and ingress point whose existing
// subjects may be considered for a local identity observation.
type SubjectScope struct {
	TenantID       string
	NodeID         string
	IngressPointID string
}

type SubjectVisibility string

const (
	SubjectIndividual        SubjectVisibility = "individual"
	SubjectAggregate         SubjectVisibility = "aggregate"
	SubjectVisibilityUnknown SubjectVisibility = "unknown"
)

// SubjectComparison is a caller-established local comparison, not a
// credential, authentication result, or proof of physical-device identity.
type SubjectComparison struct {
	ID     string
	Source string
	// Basis is the caller's description of the confidence or evidence basis;
	// this function does not interpret or validate that description.
	Basis      string
	Conclusion SubjectComparisonConclusion
}

type SubjectComparisonConclusion string

const (
	SubjectConsistent    SubjectComparisonConclusion = "consistent"
	SubjectDifferent     SubjectComparisonConclusion = "different"
	SubjectIndeterminate SubjectComparisonConclusion = "unknown"
)

type SubjectCandidate struct {
	Scope               SubjectScope
	SubjectID           string
	ComparisonsComplete bool
	Comparisons         []SubjectComparison
}

// SubjectMatchInput is a frozen, caller-verified local observation and scoped
// candidate snapshot. EvidenceAvailable means usable local evidence exists;
// it does not assert authentication. CandidateRevision must identify the
// authoritative scoped candidate/evidence snapshot whenever Complete is true.
type SubjectMatchInput struct {
	Scope             SubjectScope
	Visibility        SubjectVisibility
	EvidenceAvailable bool
	Complete          bool
	CandidateRevision uint64
	Candidates        []SubjectCandidate
}

type SubjectMatchDisposition string

const (
	SubjectReuse         SubjectMatchDisposition = "reuse"
	SubjectNoMatch       SubjectMatchDisposition = "no-match"
	SubjectConflict      SubjectMatchDisposition = "conflict"
	SubjectAmbiguous     SubjectMatchDisposition = "ambiguous"
	SubjectInsufficient  SubjectMatchDisposition = "insufficient-evidence"
	SubjectAggregateOnly SubjectMatchDisposition = "aggregate-only"
)

// SubjectConflictDetail preserves the caller-provided comparison sources and
// conclusions for an in-scope candidate with conflicting evidence.
type SubjectConflictDetail struct {
	SubjectID   string
	Comparisons []SubjectComparison
}

// SubjectMatchAssessment is a recommendation, not a persisted identity. For
// reuse or no-match, CandidateRevision is a required commit precondition.
// No-match does not allocate a subject or authorize inheriting any policy.
type SubjectMatchAssessment struct {
	Disposition       SubjectMatchDisposition
	SubjectID         string
	CandidateRevision uint64
	Conflicts         []SubjectConflictDetail
}

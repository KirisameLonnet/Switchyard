package domain

import "net/netip"

// SourceObservation describes a caller-supplied, remotely observable source
// range for one subject after any modeled translations. Scope is explicit on
// each record to prevent accidentally combining observations from tenants or
// different remote classifiers. SourceID identifies disclosure-authorized
// evidence; it is not itself proof of authenticity or actual traffic.
type SourceObservation struct {
	TenantID, NodeID, IngressInterfaceID string
	Family                               PathAddressFamily
	SubjectID, SourceID                  string
	Status                               SourceObservationStatus
	Prefix                               netip.Prefix
}

type SourceObservationStatus string

const (
	SourceObservationKnown   SourceObservationStatus = "known"
	SourceObservationUnknown SourceObservationStatus = "unknown"
)

// SourceOverlapInput contains a single remote classifier scope. Complete is a
// caller assertion about the supplied observations, not a fact this analysis
// can verify. The caller must verify snapshot authenticity, completeness,
// freshness and authorization to disclose every subject and source ID.
type SourceOverlapInput struct {
	TenantID, NodeID, IngressInterfaceID string
	Family                               PathAddressFamily
	Snapshot                             PathSnapshotRef
	Complete                             bool
	Observations                         []SourceObservation
}

// PotentialSourceOverlap reports only an intersection of modeled source IP
// ranges. It does not prove concurrent packets, indistinguishability by other
// fields, policy conflict, a valid route, or permission to install.
type PotentialSourceOverlap struct {
	FirstSubjectID, SecondSubjectID string
	FirstSourceID, SecondSourceID   string
	Prefix                          netip.Prefix
}

// UnknownSourceObservation identifies a subject whose observable source range
// was not supplied. An incomplete snapshot also makes the result unknown even
// if this list is empty.
type UnknownSourceObservation struct {
	SubjectID, SourceID string
}

// SourceOverlapResult makes no claim about other tenants or unmodeled traffic;
// an empty findings list does not establish separation or path safety.
type SourceOverlapResult struct {
	TenantID, NodeID, IngressInterfaceID string
	Family                               PathAddressFamily
	Snapshot                             PathSnapshotRef
	Unknown                              bool
	UnknownObservations                  []UnknownSourceObservation
	PotentialOverlaps                    []PotentialSourceOverlap
}

package compiler

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"unicode/utf8"

	"switchyard/internal/domain"
)

const (
	MaxSourceObservations      = 1024
	MaxPotentialSourceOverlaps = 4096
	maxSourceOverlapIDBytes    = 1024
)

// AnalyzeSourceOverlaps compares bounded, caller-supplied observations in one
// tenant and remote ingress. Snapshot digest is format-checked only, not bound
// to bytes; caller must authenticate its source, scope, completeness and
// freshness. An overlap is a potential source-IP collision, not proof that
// traffic occurs or that other observable fields cannot distinguish roles.
// This analysis never approves an installation or establishes path safety.
// The caller must not modify input.Observations concurrently with this call.
func AnalyzeSourceOverlaps(input domain.SourceOverlapInput) (domain.SourceOverlapResult, error) {
	validID := func(s string) bool {
		return len(s) <= maxSourceOverlapIDBytes && utf8.ValidString(s) && strings.TrimSpace(s) != ""
	}
	if !validID(input.TenantID) || !validID(input.NodeID) || !validID(input.IngressInterfaceID) || !validID(input.Snapshot.SourceID) || !validID(input.Snapshot.Version) || !validPathDigest(input.Snapshot.Digest) {
		return domain.SourceOverlapResult{}, fmt.Errorf("invalid scope or snapshot reference")
	}
	if input.Family != domain.PathIPv4 && input.Family != domain.PathIPv6 {
		return domain.SourceOverlapResult{}, fmt.Errorf("invalid address family")
	}
	if len(input.Observations) > MaxSourceObservations {
		return domain.SourceOverlapResult{}, fmt.Errorf("too many source observations")
	}
	result := domain.SourceOverlapResult{TenantID: input.TenantID, NodeID: input.NodeID, IngressInterfaceID: input.IngressInterfaceID, Family: input.Family, Snapshot: input.Snapshot, Unknown: !input.Complete}
	knownSet := make(map[domain.SourceObservation]struct{}, len(input.Observations))
	unknownSet := make(map[domain.UnknownSourceObservation]struct{})
	for _, observation := range input.Observations {
		if observation.TenantID != input.TenantID || observation.NodeID != input.NodeID || observation.IngressInterfaceID != input.IngressInterfaceID || observation.Family != input.Family {
			return domain.SourceOverlapResult{}, fmt.Errorf("observation scope mismatch")
		}
		if !validID(observation.SubjectID) || !validID(observation.SourceID) {
			return domain.SourceOverlapResult{}, fmt.Errorf("invalid observation subject or source")
		}
		switch observation.Status {
		case domain.SourceObservationKnown:
			if !observation.Prefix.IsValid() || observation.Prefix.Addr().Is4In6() || (observation.Prefix.Addr().Is4() != (input.Family == domain.PathIPv4)) || observation.Prefix.Addr().Zone() != "" {
				return domain.SourceOverlapResult{}, fmt.Errorf("invalid observation prefix or address family")
			}
			observation.Prefix = observation.Prefix.Masked()
			knownSet[observation] = struct{}{}
		case domain.SourceObservationUnknown:
			if observation.Prefix.IsValid() {
				return domain.SourceOverlapResult{}, fmt.Errorf("unknown observation must not have a prefix")
			}
			result.Unknown = true
			unknownSet[domain.UnknownSourceObservation{SubjectID: observation.SubjectID, SourceID: observation.SourceID}] = struct{}{}
		default:
			return domain.SourceOverlapResult{}, fmt.Errorf("invalid observation status")
		}
	}
	for u := range unknownSet {
		result.UnknownObservations = append(result.UnknownObservations, u)
	}
	sort.Slice(result.UnknownObservations, func(i, j int) bool {
		a, b := result.UnknownObservations[i], result.UnknownObservations[j]
		if a.SubjectID != b.SubjectID {
			return a.SubjectID < b.SubjectID
		}
		return a.SourceID < b.SourceID
	})
	known := make([]domain.SourceObservation, 0, len(knownSet))
	for v := range knownSet {
		known = append(known, v)
	}
	sort.Slice(known, func(i, j int) bool {
		a, b := known[i], known[j]
		if a.SubjectID != b.SubjectID {
			return a.SubjectID < b.SubjectID
		}
		if a.SourceID != b.SourceID {
			return a.SourceID < b.SourceID
		}
		return compareSourcePrefix(a.Prefix, b.Prefix) < 0
	})
	findings := make(map[domain.PotentialSourceOverlap]struct{})
	for i, a := range known {
		for _, b := range known[i+1:] {
			if a.SubjectID == b.SubjectID || !a.Prefix.Overlaps(b.Prefix) {
				continue
			}
			intersection := a.Prefix
			if b.Prefix.Bits() > intersection.Bits() {
				intersection = b.Prefix
			}
			f := domain.PotentialSourceOverlap{FirstSubjectID: a.SubjectID, SecondSubjectID: b.SubjectID, FirstSourceID: a.SourceID, SecondSourceID: b.SourceID, Prefix: intersection}
			findings[f] = struct{}{}
			if len(findings) > MaxPotentialSourceOverlaps {
				return domain.SourceOverlapResult{}, fmt.Errorf("too many potential source overlaps")
			}
		}
	}
	for f := range findings {
		result.PotentialOverlaps = append(result.PotentialOverlaps, f)
	}
	sort.Slice(result.PotentialOverlaps, func(i, j int) bool {
		a, b := result.PotentialOverlaps[i], result.PotentialOverlaps[j]
		if a.FirstSubjectID != b.FirstSubjectID {
			return a.FirstSubjectID < b.FirstSubjectID
		}
		if a.SecondSubjectID != b.SecondSubjectID {
			return a.SecondSubjectID < b.SecondSubjectID
		}
		if a.FirstSourceID != b.FirstSourceID {
			return a.FirstSourceID < b.FirstSourceID
		}
		if a.SecondSourceID != b.SecondSourceID {
			return a.SecondSourceID < b.SecondSourceID
		}
		return compareSourcePrefix(a.Prefix, b.Prefix) < 0
	})
	return result, nil
}

func compareSourcePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	if a.Bits() < b.Bits() {
		return -1
	}
	if a.Bits() > b.Bits() {
		return 1
	}
	return 0
}

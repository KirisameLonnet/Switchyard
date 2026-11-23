package inventory

import (
	"fmt"
	"sort"
	"strings"

	"switchyard/internal/domain"
)

// AssessSubjectMatch only compares caller-established conclusions for the
// given exact tenant/node/ingress scope. The caller must verify the evidence,
// visibility and completeness and obtain the candidate list and revision from
// one consistent authority read. Equal strings such as MAC, hostname or peer
// key are never inferred to authenticate or identify a subject here.
//
// This function never allocates IDs, copies bindings or writes state. A caller
// using reuse or no-match must atomically compare CandidateRevision against
// the authoritative scoped candidate/evidence state, and must revalidate the
// observation/evidence freshness before committing; on change it must reread
// and reassess. These operations are not implemented by this pure function.
func AssessSubjectMatch(input domain.SubjectMatchInput) (domain.SubjectMatchAssessment, error) {
	if err := validateSubjectScope(input.Scope); err != nil {
		return domain.SubjectMatchAssessment{}, err
	}
	switch input.Visibility {
	case domain.SubjectAggregate:
		return domain.SubjectMatchAssessment{Disposition: domain.SubjectAggregateOnly}, nil
	case domain.SubjectVisibilityUnknown:
		return domain.SubjectMatchAssessment{Disposition: domain.SubjectInsufficient}, nil
	case domain.SubjectIndividual:
	default:
		return domain.SubjectMatchAssessment{}, fmt.Errorf("invalid subject visibility %q", input.Visibility)
	}
	if input.Complete && input.CandidateRevision == 0 {
		return domain.SubjectMatchAssessment{}, fmt.Errorf("complete candidate snapshot requires an authority revision")
	}
	if !input.EvidenceAvailable {
		return domain.SubjectMatchAssessment{Disposition: domain.SubjectInsufficient}, nil
	}

	ids := make(map[string]bool)
	var matchID string
	matchCount := 0
	unknown := false
	var conflicts []domain.SubjectConflictDetail
	for _, candidate := range input.Candidates {
		// Exclude other tenants, nodes and ingress points before looking at
		// their identity or comparison data. Incomplete relevant scope cannot
		// safely be treated as an unrelated candidate.
		if strings.TrimSpace(candidate.Scope.TenantID) == "" {
			return domain.SubjectMatchAssessment{}, fmt.Errorf("candidate tenant is required")
		}
		if candidate.Scope.TenantID != input.Scope.TenantID {
			continue
		}
		if strings.TrimSpace(candidate.Scope.NodeID) == "" {
			return domain.SubjectMatchAssessment{}, fmt.Errorf("candidate node is required")
		}
		if candidate.Scope.NodeID != input.Scope.NodeID {
			continue
		}
		if strings.TrimSpace(candidate.Scope.IngressPointID) == "" {
			return domain.SubjectMatchAssessment{}, fmt.Errorf("candidate ingress point is required")
		}
		if candidate.Scope.IngressPointID != input.Scope.IngressPointID {
			continue
		}
		if strings.TrimSpace(candidate.SubjectID) == "" || ids[candidate.SubjectID] {
			return domain.SubjectMatchAssessment{}, fmt.Errorf("candidate subject ID must be nonempty and unique within the scope")
		}
		ids[candidate.SubjectID] = true
		comparisonIDs := make(map[string]bool)
		consistent, different, indeterminate := false, false, !candidate.ComparisonsComplete || len(candidate.Comparisons) == 0
		for _, comparison := range candidate.Comparisons {
			if strings.TrimSpace(comparison.ID) == "" || strings.TrimSpace(comparison.Source) == "" || comparisonIDs[comparison.ID] {
				return domain.SubjectMatchAssessment{}, fmt.Errorf("candidate %q requires unique comparison IDs and sources", candidate.SubjectID)
			}
			comparisonIDs[comparison.ID] = true
			switch comparison.Conclusion {
			case domain.SubjectConsistent:
				consistent = true
			case domain.SubjectDifferent:
				different = true
			case domain.SubjectIndeterminate:
				indeterminate = true
			default:
				return domain.SubjectMatchAssessment{}, fmt.Errorf("candidate %q has unknown comparison conclusion %q", candidate.SubjectID, comparison.Conclusion)
			}
		}
		if consistent && different {
			comparisons := append([]domain.SubjectComparison(nil), candidate.Comparisons...)
			sort.Slice(comparisons, func(i, j int) bool { return comparisons[i].ID < comparisons[j].ID })
			conflicts = append(conflicts, domain.SubjectConflictDetail{SubjectID: candidate.SubjectID, Comparisons: comparisons})
		} else if indeterminate {
			unknown = true
		} else if consistent {
			matchID = candidate.SubjectID
			matchCount++
		}
	}
	switch {
	case len(conflicts) != 0:
		sort.Slice(conflicts, func(i, j int) bool { return conflicts[i].SubjectID < conflicts[j].SubjectID })
		return domain.SubjectMatchAssessment{Disposition: domain.SubjectConflict, Conflicts: conflicts}, nil
	case matchCount > 1:
		return domain.SubjectMatchAssessment{Disposition: domain.SubjectAmbiguous}, nil
	case unknown || !input.Complete:
		return domain.SubjectMatchAssessment{Disposition: domain.SubjectInsufficient}, nil
	case matchCount == 1:
		return domain.SubjectMatchAssessment{Disposition: domain.SubjectReuse, SubjectID: matchID, CandidateRevision: input.CandidateRevision}, nil
	default:
		return domain.SubjectMatchAssessment{Disposition: domain.SubjectNoMatch, CandidateRevision: input.CandidateRevision}, nil
	}
}

func validateSubjectScope(scope domain.SubjectScope) error {
	if strings.TrimSpace(scope.TenantID) == "" || strings.TrimSpace(scope.NodeID) == "" || strings.TrimSpace(scope.IngressPointID) == "" {
		return fmt.Errorf("tenant, node and ingress point are required")
	}
	return nil
}

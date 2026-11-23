package inventory

import (
	"reflect"
	"testing"

	"switchyard/internal/domain"
)

func subjectScope() domain.SubjectScope {
	return domain.SubjectScope{TenantID: "tenant", NodeID: "node", IngressPointID: "entry-a"}
}

func comparison(id string, conclusion domain.SubjectComparisonConclusion) domain.SubjectComparison {
	return domain.SubjectComparison{ID: id, Source: "local-inventory", Conclusion: conclusion}
}

func candidate(id string, scope domain.SubjectScope, conclusions ...domain.SubjectComparisonConclusion) domain.SubjectCandidate {
	c := domain.SubjectCandidate{Scope: scope, SubjectID: id, ComparisonsComplete: true}
	for i, conclusion := range conclusions {
		c.Comparisons = append(c.Comparisons, comparison(string(rune('a'+i)), conclusion))
	}
	return c
}

func subjectInput(candidates ...domain.SubjectCandidate) domain.SubjectMatchInput {
	return domain.SubjectMatchInput{Scope: subjectScope(), Visibility: domain.SubjectIndividual, EvidenceAvailable: true, Complete: true, CandidateRevision: 12, Candidates: candidates}
}

func TestAssessSubjectMatchReconnectAndScopeIsolation(t *testing.T) {
	local := candidate("local-subject", subjectScope(), domain.SubjectConsistent)
	for _, change := range []struct {
		name  string
		apply func(*domain.SubjectScope)
	}{
		{"other ingress", func(s *domain.SubjectScope) { s.IngressPointID = "entry-b" }},
		{"other node", func(s *domain.SubjectScope) { s.NodeID = "other-node" }},
		{"other tenant", func(s *domain.SubjectScope) { s.TenantID = "other-tenant" }},
	} {
		t.Run(change.name, func(t *testing.T) {
			otherScope := subjectScope()
			change.apply(&otherScope)
			// Same comparison conclusions across scopes do not imply the same
			// device, and the other subject ID must not be returned or inherited.
			other := candidate("other-subject", otherScope, domain.SubjectConsistent)
			got, err := AssessSubjectMatch(subjectInput(local, other))
			want := domain.SubjectMatchAssessment{Disposition: domain.SubjectReuse, SubjectID: "local-subject", CandidateRevision: 12}
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("reconnect: %#v, %v; want %#v", got, err, want)
			}
			got, err = AssessSubjectMatch(subjectInput(other))
			want = domain.SubjectMatchAssessment{Disposition: domain.SubjectNoMatch, CandidateRevision: 12}
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("other scope must not be reused: %#v, %v", got, err)
			}
		})
	}
}

func TestAssessSubjectMatchConflictsAndUnknowns(t *testing.T) {
	scope := subjectScope()
	one := candidate("one", scope, domain.SubjectConsistent)
	different := candidate("different", scope, domain.SubjectDifferent)
	unknown := candidate("unknown", scope, domain.SubjectIndeterminate)
	conflict := candidate("conflict", scope, domain.SubjectConsistent, domain.SubjectDifferent)
	tests := []struct {
		name  string
		input domain.SubjectMatchInput
		want  domain.SubjectMatchDisposition
	}{
		{"one candidate", subjectInput(one, different), domain.SubjectReuse},
		{"no candidates", subjectInput(), domain.SubjectNoMatch},
		{"all ruled out", subjectInput(different), domain.SubjectNoMatch},
		{"multiple matches", subjectInput(one, candidate("two", scope, domain.SubjectConsistent)), domain.SubjectAmbiguous},
		{"unknown competing candidate", subjectInput(one, unknown), domain.SubjectInsufficient},
		{"unknown alone", subjectInput(unknown), domain.SubjectInsufficient},
		{"conflict in comparison evidence", subjectInput(one, conflict), domain.SubjectConflict},
		{"missing candidate evidence", subjectInput(candidate("empty", scope)), domain.SubjectInsufficient},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			original := append([]domain.SubjectCandidate(nil), tt.input.Candidates...)
			got, err := AssessSubjectMatch(tt.input)
			if err != nil || got.Disposition != tt.want {
				t.Fatalf("got %#v, %v; want %s", got, err, tt.want)
			}
			if tt.want == domain.SubjectReuse && (got.SubjectID != "one" || got.CandidateRevision != 12) {
				t.Fatalf("invalid reuse precondition: %#v", got)
			}
			if tt.want != domain.SubjectReuse && got.SubjectID != "" {
				t.Fatalf("non-reuse returned a subject: %#v", got)
			}
			if tt.want != domain.SubjectReuse && tt.want != domain.SubjectNoMatch && got.CandidateRevision != 0 {
				t.Fatalf("non-actionable result returned precondition: %#v", got)
			}
			if !reflect.DeepEqual(original, tt.input.Candidates) {
				t.Fatal("assessment changed caller candidates")
			}
		})
	}
}

func TestAssessSubjectMatchPreservesConflictSources(t *testing.T) {
	c := candidate("subject", subjectScope(), domain.SubjectDifferent, domain.SubjectConsistent)
	c.Comparisons[0].Source = "neighbor"
	c.Comparisons[1].Source = "local-lease"
	c.Comparisons[0].Basis = "neighbor record reported by this ingress"
	c.Comparisons[1].Basis = "lease record at the same ingress"
	got, err := AssessSubjectMatch(subjectInput(c))
	if err != nil || got.Disposition != domain.SubjectConflict || len(got.Conflicts) != 1 || !reflect.DeepEqual(got.Conflicts[0].Comparisons, c.Comparisons) {
		t.Fatalf("conflict source lost: %#v, %v", got, err)
	}
	got.Conflicts[0].Comparisons[0].Source = "modified"
	if c.Comparisons[0].Source != "neighbor" {
		t.Fatal("conflict result aliases input comparisons")
	}
}

func TestAssessSubjectMatchConflictOrderIsStable(t *testing.T) {
	a := candidate("a", subjectScope(), domain.SubjectConsistent, domain.SubjectDifferent)
	b := candidate("b", subjectScope(), domain.SubjectConsistent, domain.SubjectDifferent)
	want, err := AssessSubjectMatch(subjectInput(a, b))
	if err != nil {
		t.Fatal(err)
	}
	a.Comparisons[0], a.Comparisons[1] = a.Comparisons[1], a.Comparisons[0]
	b.Comparisons[0], b.Comparisons[1] = b.Comparisons[1], b.Comparisons[0]
	got, err := AssessSubjectMatch(subjectInput(b, a))
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("conflict ordering changed: %#v, %v; want %#v", got, err, want)
	}
}

func TestAssessSubjectMatchIncompleteAndAggregate(t *testing.T) {
	one := candidate("one", subjectScope(), domain.SubjectConsistent)
	tests := []struct {
		name   string
		change func(*domain.SubjectMatchInput)
		want   domain.SubjectMatchDisposition
	}{
		{"incomplete candidate snapshot", func(in *domain.SubjectMatchInput) { in.Complete = false }, domain.SubjectInsufficient},
		{"incomplete comparisons", func(in *domain.SubjectMatchInput) { in.Candidates[0].ComparisonsComplete = false }, domain.SubjectInsufficient},
		{"no trusted local evidence", func(in *domain.SubjectMatchInput) { in.EvidenceAvailable = false }, domain.SubjectInsufficient},
		{"unknown visibility", func(in *domain.SubjectMatchInput) { in.Visibility = domain.SubjectVisibilityUnknown }, domain.SubjectInsufficient},
		{"aggregate observation", func(in *domain.SubjectMatchInput) { in.Visibility = domain.SubjectAggregate }, domain.SubjectAggregateOnly},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := subjectInput(one)
			tt.change(&in)
			got, err := AssessSubjectMatch(in)
			if err != nil || got.Disposition != tt.want || got.SubjectID != "" || got.CandidateRevision != 0 {
				t.Fatalf("got %#v, %v; want %s with no assignment", got, err, tt.want)
			}
		})
	}
}

func TestAssessSubjectMatchRejectsMalformedRelevantInputs(t *testing.T) {
	tests := []struct {
		name   string
		change func(*domain.SubjectMatchInput)
	}{
		{"missing tenant", func(in *domain.SubjectMatchInput) { in.Scope.TenantID = "" }},
		{"missing node", func(in *domain.SubjectMatchInput) { in.Scope.NodeID = "" }},
		{"missing ingress", func(in *domain.SubjectMatchInput) { in.Scope.IngressPointID = "" }},
		{"unknown visibility enum", func(in *domain.SubjectMatchInput) { in.Visibility = "other" }},
		{"zero revision with complete list", func(in *domain.SubjectMatchInput) { in.CandidateRevision = 0 }},
		{"missing relevant candidate ingress", func(in *domain.SubjectMatchInput) { in.Candidates[0].Scope.IngressPointID = "" }},
		{"missing relevant candidate ID", func(in *domain.SubjectMatchInput) { in.Candidates[0].SubjectID = "" }},
		{"duplicate relevant candidate", func(in *domain.SubjectMatchInput) { in.Candidates = append(in.Candidates, in.Candidates[0]) }},
		{"missing source", func(in *domain.SubjectMatchInput) { in.Candidates[0].Comparisons[0].Source = "" }},
		{"unknown conclusion", func(in *domain.SubjectMatchInput) { in.Candidates[0].Comparisons[0].Conclusion = "invalid" }},
		{"duplicate comparison", func(in *domain.SubjectMatchInput) {
			in.Candidates[0].Comparisons = append(in.Candidates[0].Comparisons, in.Candidates[0].Comparisons[0])
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := subjectInput(candidate("one", subjectScope(), domain.SubjectConsistent))
			tt.change(&in)
			got, err := AssessSubjectMatch(in)
			if err == nil || !reflect.DeepEqual(got, domain.SubjectMatchAssessment{}) {
				t.Fatalf("malformed input: %#v, %v", got, err)
			}
		})
	}
}

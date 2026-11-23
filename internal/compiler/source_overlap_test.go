package compiler

import (
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func overlapInput(family domain.PathAddressFamily) domain.SourceOverlapInput {
	return domain.SourceOverlapInput{TenantID: "tenant", NodeID: "remote", IngressInterfaceID: "eth0", Family: family, Complete: true, Snapshot: domain.PathSnapshotRef{SourceID: "inventory", Version: "v1", Digest: strings.Repeat("a", 64)}}
}
func observation(in domain.SourceOverlapInput, subject, source, prefix string) domain.SourceObservation {
	return domain.SourceObservation{TenantID: in.TenantID, NodeID: in.NodeID, IngressInterfaceID: in.IngressInterfaceID, Family: in.Family, SubjectID: subject, SourceID: source, Status: domain.SourceObservationKnown, Prefix: netip.MustParsePrefix(prefix)}
}

func TestSourceOverlapPotentialAndStable(t *testing.T) {
	in := overlapInput(domain.PathIPv4)
	a := observation(in, "role-a", "nat-a", "192.0.2.8/24")
	b := observation(in, "role-b", "nat-b", "192.0.2.7/32")
	c := observation(in, "role-a", "nat-a", "192.0.2.0/24")
	other := observation(in, "role-c", "nat-c", "198.51.100.0/24")
	in.Observations = []domain.SourceObservation{b, other, a, c}
	got, err := AnalyzeSourceOverlaps(in)
	if err != nil {
		t.Fatal(err)
	}
	want := []domain.PotentialSourceOverlap{{FirstSubjectID: "role-a", SecondSubjectID: "role-b", FirstSourceID: "nat-a", SecondSourceID: "nat-b", Prefix: netip.MustParsePrefix("192.0.2.7/32")}}
	if got.Unknown || !reflect.DeepEqual(got.PotentialOverlaps, want) {
		t.Fatalf("unexpected result: %+v", got)
	}
	in.Observations = []domain.SourceObservation{c, a, other, b}
	again, err := AnalyzeSourceOverlaps(in)
	if err != nil || !reflect.DeepEqual(got, again) {
		t.Fatalf("unstable result: %+v %v", again, err)
	}
	in.Observations[0].SubjectID = "mutated"
	if !reflect.DeepEqual(got.PotentialOverlaps, want) {
		t.Fatal("output aliases input")
	}
	again.PotentialOverlaps[0].FirstSubjectID = "mutated"
	if !reflect.DeepEqual(got.PotentialOverlaps, want) {
		t.Fatal("results alias each other")
	}
}

func TestSourceOverlapIPv6AndUnknown(t *testing.T) {
	in := overlapInput(domain.PathIPv6)
	u := domain.SourceObservation{TenantID: in.TenantID, NodeID: in.NodeID, IngressInterfaceID: in.IngressInterfaceID, Family: in.Family, SubjectID: "c", SourceID: "uncertain", Status: domain.SourceObservationUnknown}
	in.Observations = []domain.SourceObservation{observation(in, "a", "one", "2001:db8::1/64"), observation(in, "b", "two", "2001:db8::2/128"), u, u}
	got, err := AnalyzeSourceOverlaps(in)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Unknown || len(got.UnknownObservations) != 1 || len(got.PotentialOverlaps) != 1 || got.PotentialOverlaps[0].Prefix.String() != "2001:db8::2/128" {
		t.Fatalf("unexpected: %+v", got)
	}
	in.Complete = false
	in.Observations = nil
	got, err = AnalyzeSourceOverlaps(in)
	if err != nil || !got.Unknown {
		t.Fatalf("incomplete snapshot should be unknown: %+v %v", got, err)
	}
}

func TestSourceOverlapSameSNATAndSingleSubject(t *testing.T) {
	in := overlapInput(domain.PathIPv4)
	in.Observations = []domain.SourceObservation{
		observation(in, "a", "first", "203.0.113.10/32"),
		observation(in, "a", "second", "203.0.113.10/32"),
	}
	got, err := AnalyzeSourceOverlaps(in)
	if err != nil || got.Unknown || len(got.PotentialOverlaps) != 0 {
		t.Fatalf("one subject must not conflict with itself: %+v %v", got, err)
	}
	in.Observations = append(in.Observations, observation(in, "b", "third", "203.0.113.10/32"))
	got, err = AnalyzeSourceOverlaps(in)
	if err != nil || got.Unknown || len(got.PotentialOverlaps) != 2 {
		t.Fatalf("same SNAT should retain both evidence sources: %+v %v", got, err)
	}
	for _, overlap := range got.PotentialOverlaps {
		if overlap.Prefix.String() != "203.0.113.10/32" || overlap.SecondSourceID != "third" {
			t.Fatalf("unexpected overlap: %+v", overlap)
		}
	}
}

func TestSourceOverlapRejectsInvalidScopeAndEvidence(t *testing.T) {
	tests := []struct {
		name   string
		change func(*domain.SourceOverlapInput)
	}{
		{"tenant", func(in *domain.SourceOverlapInput) { in.Observations[0].TenantID = "other" }},
		{"node", func(in *domain.SourceOverlapInput) { in.Observations[0].NodeID = "other" }},
		{"ingress", func(in *domain.SourceOverlapInput) { in.Observations[0].IngressInterfaceID = "other" }},
		{"record family", func(in *domain.SourceOverlapInput) { in.Observations[0].Family = domain.PathIPv6 }},
		{"prefix family", func(in *domain.SourceOverlapInput) {
			in.Observations[0].Prefix = netip.MustParsePrefix("2001:db8::/32")
		}},
		{"mapped ipv4", func(in *domain.SourceOverlapInput) {
			in.Observations[0].Prefix = netip.MustParsePrefix("::ffff:192.0.2.1/128")
		}},
		{"invalid status", func(in *domain.SourceOverlapInput) { in.Observations[0].Status = "" }},
		{"unknown with prefix", func(in *domain.SourceOverlapInput) { in.Observations[0].Status = domain.SourceObservationUnknown }},
		{"invalid utf8", func(in *domain.SourceOverlapInput) { in.Observations[0].SourceID = "\xff" }},
		{"invalid digest", func(in *domain.SourceOverlapInput) { in.Snapshot.Digest = "not-a-digest" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := overlapInput(domain.PathIPv4)
			in.Observations = []domain.SourceObservation{observation(in, "a", "src", "192.0.2.0/24")}
			tt.change(&in)
			got, err := AnalyzeSourceOverlaps(in)
			if err == nil || !reflect.DeepEqual(got, domain.SourceOverlapResult{}) {
				t.Fatalf("expected fail closed: %+v %v", got, err)
			}
		})
	}
}

func TestSourceOverlapLimits(t *testing.T) {
	in := overlapInput(domain.PathIPv4)
	in.Observations = make([]domain.SourceObservation, MaxSourceObservations+1)
	if _, err := AnalyzeSourceOverlaps(in); err == nil {
		t.Fatal("expected input bound")
	}
	in.Observations = nil
	for i := 0; i < 100; i++ {
		in.Observations = append(in.Observations, observation(in, fmt.Sprintf("role-%03d", i), "source", "0.0.0.0/0"))
	}
	got, err := AnalyzeSourceOverlaps(in)
	if err == nil || !reflect.DeepEqual(got, domain.SourceOverlapResult{}) {
		t.Fatal("expected output bound without partial results")
	}
}

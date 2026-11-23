package inventory

import (
	"reflect"
	"testing"
	"time"

	"switchyard/internal/domain"
)

func boot(id string, generation uint64) domain.ObservationBoot {
	return domain.ObservationBoot{TenantID: "tenant", NodeID: "node", BootID: id, Generation: generation}
}

func header(b domain.ObservationBoot, sequence uint64, hash string) domain.ObservationHeader {
	return domain.ObservationHeader{
		Boot: b, Sequence: sequence, SnapshotHash: hash,
		ObservedAt: time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC), Source: "agent",
		FullSnapshot: true, ContentVerified: true,
	}
}

func assessForTest(current *domain.ObservationWatermark, verified *domain.ObservationBoot, observation domain.ObservationHeader) (domain.ObservationAssessment, error) {
	var revision uint64
	if current != nil {
		revision = 12
	}
	var verifiedState *domain.VerifiedObservationBoot
	if verified != nil {
		verifiedState = &domain.VerifiedObservationBoot{Boot: *verified, Revision: 8}
	}
	return AssessObservation(current, revision, verifiedState, observation)
}

func TestAssessObservationSameBoot(t *testing.T) {
	a := boot("a", 1)
	current := domain.ObservationWatermark{Boot: a, Sequence: 10, SnapshotHash: "hash-10"}
	tests := []struct {
		name string
		obs  domain.ObservationHeader
		want domain.ObservationDisposition
	}{
		{"new sequence", header(a, 11, "hash-11"), domain.ObservationAccept},
		{"sequence jump with full snapshot", header(a, 20, "hash-20"), domain.ObservationAccept},
		{"late", header(a, 9, "hash-9"), domain.ObservationStale},
		{"duplicate", header(a, 10, "hash-10"), domain.ObservationDuplicate},
		{"same sequence changed content", header(a, 10, "different"), domain.ObservationConflict},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := assessForTest(&current, &a, tt.obs)
			if err != nil || got.Disposition != tt.want {
				t.Fatalf("got %#v, %v; want %s", got, err, tt.want)
			}
			if tt.want == domain.ObservationAccept {
				want := domain.ObservationWatermark{Boot: tt.obs.Boot, Sequence: tt.obs.Sequence, SnapshotHash: tt.obs.SnapshotHash}
				if got.Next == nil || *got.Next != want {
					t.Fatalf("next = %#v; want %#v", got.Next, want)
				}
			} else if got.Next != nil {
				t.Fatalf("non-accept result included watermark: %#v", got)
			}
		})
	}
	if current.Sequence != 10 || current.SnapshotHash != "hash-10" {
		t.Fatal("assessment changed the caller's current watermark")
	}
}

func TestAssessObservationRequiresVerifiedCurrentBootAndCompleteData(t *testing.T) {
	a := boot("a", 1)
	current := domain.ObservationWatermark{Boot: a, Sequence: 10, SnapshotHash: "hash-10"}
	obs := header(a, 11, "hash-11")
	got, err := assessForTest(nil, nil, obs)
	if err != nil || got.Disposition != domain.ObservationResyncRequired || got.Next != nil {
		t.Fatalf("unverified first boot: %#v, %v", got, err)
	}
	got, err = assessForTest(nil, &a, obs)
	if err != nil || got.Disposition != domain.ObservationAccept || got.Next == nil {
		t.Fatalf("verified first full snapshot: %#v, %v", got, err)
	}
	for _, change := range []func(*domain.ObservationHeader){
		func(o *domain.ObservationHeader) { o.FullSnapshot = false },
		func(o *domain.ObservationHeader) { o.ContentVerified = false },
	} {
		incomplete := obs
		change(&incomplete)
		got, err = assessForTest(&current, &a, incomplete)
		if err != nil || got.Disposition != domain.ObservationResyncRequired || got.Next != nil {
			t.Fatalf("incomplete observation advanced watermark: %#v, %v", got, err)
		}
	}
}

func TestAssessObservationBootTransitionsAndDelayedMessages(t *testing.T) {
	a, b, c := boot("a", 1), boot("b", 2), boot("c", 3)
	old := domain.ObservationWatermark{Boot: a, Sequence: 100, SnapshotHash: "old"}
	newHeader := header(b, 1, "new")
	for _, tc := range []struct {
		name     string
		current  *domain.ObservationWatermark
		verified *domain.ObservationBoot
		obs      domain.ObservationHeader
		want     domain.ObservationDisposition
	}{
		{"unknown boot is not accepted", &old, nil, newHeader, domain.ObservationResyncRequired},
		{"new boot not current", &old, &a, newHeader, domain.ObservationResyncRequired},
		{"verified new boot with full snapshot", &old, &b, newHeader, domain.ObservationAccept},
		{"old boot while new boot active", &old, &b, header(a, 200, "late"), domain.ObservationStale},
		{"new unknown boot", &old, &b, header(c, 1, "unknown"), domain.ObservationResyncRequired},
		{"same generation different boot", &old, &a, header(boot("different", 1), 101, "other"), domain.ObservationConflict},
		{"authority reuses generation", &old, &domain.ObservationBoot{TenantID: "tenant", NodeID: "node", BootID: "different", Generation: 1}, newHeader, domain.ObservationConflict},
		{"authority advances generation for same boot", &old, &domain.ObservationBoot{TenantID: "tenant", NodeID: "node", BootID: "a", Generation: 2}, header(boot("a", 2), 1, "new"), domain.ObservationConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := assessForTest(tc.current, tc.verified, tc.obs)
			if err != nil || got.Disposition != tc.want || (got.Next != nil) != (tc.want == domain.ObservationAccept) {
				t.Fatalf("got %#v, %v; want %s", got, err, tc.want)
			}
		})
	}
	newWatermark := domain.ObservationWatermark{Boot: b, Sequence: 1, SnapshotHash: "new"}
	got, err := assessForTest(&newWatermark, &a, header(a, 1000, "late"))
	if err != nil || got.Disposition != domain.ObservationResyncRequired || got.Next != nil {
		t.Fatalf("stale authority accepted after reboot: %#v, %v", got, err)
	}
	got, err = assessForTest(&newWatermark, &b, header(a, 1000, "late"))
	if err != nil || got.Disposition != domain.ObservationStale || got.Next != nil {
		t.Fatalf("late old boot accepted: %#v, %v", got, err)
	}
	partial := newHeader
	partial.FullSnapshot = false
	got, err = assessForTest(&old, &b, partial)
	if err != nil || got.Disposition != domain.ObservationResyncRequired || got.Next != nil {
		t.Fatalf("reboot advanced without full snapshot: %#v, %v", got, err)
	}
}

func TestAssessObservationScopeValidationAndClockIndependence(t *testing.T) {
	a := boot("a", 1)
	current := domain.ObservationWatermark{Boot: a, Sequence: 4, SnapshotHash: "prior"}
	for _, tc := range []struct {
		name   string
		change func(*domain.ObservationHeader)
	}{
		{"different tenant", func(o *domain.ObservationHeader) { o.Boot.TenantID = "other" }},
		{"different node", func(o *domain.ObservationHeader) { o.Boot.NodeID = "other" }},
		{"missing hash", func(o *domain.ObservationHeader) { o.SnapshotHash = "" }},
		{"missing time", func(o *domain.ObservationHeader) { o.ObservedAt = time.Time{} }},
		{"missing source", func(o *domain.ObservationHeader) { o.Source = "" }},
		{"missing boot", func(o *domain.ObservationHeader) { o.Boot.BootID = "" }},
		{"missing generation", func(o *domain.ObservationHeader) { o.Boot.Generation = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obs := header(a, 5, "next")
			tc.change(&obs)
			if got, err := assessForTest(&current, &a, obs); err == nil || got.Next != nil {
				t.Fatalf("invalid input: got %#v, %v", got, err)
			}
		})
	}
	obs := header(a, 5, "next")
	obs.ObservedAt = time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	before := obs
	got, err := assessForTest(&current, &a, obs)
	if err != nil || got.Disposition != domain.ObservationAccept || !reflect.DeepEqual(obs, before) {
		t.Fatalf("clock changed ordering or inputs: %#v, %v", got, err)
	}
}

// This models the caller's required comparisons; the actual authority,
// persistence and transaction are not implemented by AssessObservation.
func TestProposedPreconditionsRejectInterleavedAuthorityChanges(t *testing.T) {
	type model struct {
		boot              domain.VerifiedObservationBoot
		watermark         domain.ObservationWatermark
		watermarkRevision uint64
		snapshot          string
	}
	commit := func(m *model, proposal domain.ObservationAssessment, snapshot string) bool {
		if proposal.Disposition != domain.ObservationAccept || proposal.Next == nil || proposal.Preconditions == nil ||
			proposal.Preconditions.BootRevision != m.boot.Revision || proposal.Preconditions.WatermarkRevision != m.watermarkRevision {
			return false
		}
		m.watermark = *proposal.Next
		m.snapshot = snapshot
		m.watermarkRevision++
		return true
	}
	a, b := boot("a", 1), boot("b", 2)
	newModel := func() model {
		return model{boot: domain.VerifiedObservationBoot{Boot: a, Revision: 10}, watermark: domain.ObservationWatermark{Boot: a, Sequence: 4, SnapshotHash: "prior"}, watermarkRevision: 20, snapshot: "prior"}
	}
	t.Run("boot changes between assessment and commit", func(t *testing.T) {
		m := newModel()
		obs := header(a, 5, "old-boot-candidate")
		proposal, err := AssessObservation(&m.watermark, m.watermarkRevision, &m.boot, obs)
		if err != nil || proposal.Disposition != domain.ObservationAccept {
			t.Fatalf("proposal: %#v, %v", proposal, err)
		}
		m.boot = domain.VerifiedObservationBoot{Boot: b, Revision: 11}
		if commit(&m, proposal, "old-boot-candidate") || m.snapshot != "prior" || m.watermark.Sequence != 4 {
			t.Fatal("boot change allowed stale snapshot to commit")
		}
		retry, err := AssessObservation(&m.watermark, m.watermarkRevision, &m.boot, obs)
		if err != nil || retry.Disposition != domain.ObservationStale || retry.Next != nil {
			t.Fatalf("reassessment: %#v, %v", retry, err)
		}
	})
	t.Run("watermark changes between assessment and commit", func(t *testing.T) {
		m := newModel()
		proposal, err := AssessObservation(&m.watermark, m.watermarkRevision, &m.boot, header(a, 5, "candidate"))
		if err != nil || proposal.Disposition != domain.ObservationAccept {
			t.Fatalf("proposal: %#v, %v", proposal, err)
		}
		m.watermark.Sequence = 6
		m.watermark.SnapshotHash = "newer"
		m.watermarkRevision++
		m.snapshot = "newer"
		if commit(&m, proposal, "candidate") || m.snapshot != "newer" || m.watermark.Sequence != 6 {
			t.Fatal("watermark change allowed stale snapshot to commit")
		}
	})
	t.Run("boot revision detects change even if values return", func(t *testing.T) {
		m := newModel()
		proposal, err := AssessObservation(&m.watermark, m.watermarkRevision, &m.boot, header(a, 5, "candidate"))
		if err != nil || proposal.Disposition != domain.ObservationAccept {
			t.Fatalf("proposal: %#v, %v", proposal, err)
		}
		m.boot.Revision += 2
		if commit(&m, proposal, "candidate") || m.snapshot != "prior" {
			t.Fatal("boot authority revision reuse allowed an outdated proposal")
		}
	})
}

func TestAssessObservationRequiresConsistentAuthorityRevisions(t *testing.T) {
	a := boot("a", 1)
	verified := domain.VerifiedObservationBoot{Boot: a, Revision: 10}
	current := domain.ObservationWatermark{Boot: a, Sequence: 4, SnapshotHash: "prior"}
	obs := header(a, 5, "next")
	for _, tc := range []struct {
		name     string
		current  *domain.ObservationWatermark
		revision uint64
		verified *domain.VerifiedObservationBoot
	}{
		{"absent watermark with revision", nil, 12, &verified},
		{"present watermark without revision", &current, 0, &verified},
		{"boot without revision", &current, 12, &domain.VerifiedObservationBoot{Boot: a}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := AssessObservation(tc.current, tc.revision, tc.verified, obs)
			if err == nil || got.Next != nil || got.Preconditions != nil {
				t.Fatalf("invalid revisions: %#v, %v", got, err)
			}
		})
	}
	got, err := AssessObservation(nil, 0, &verified, obs)
	if err != nil || got.Preconditions == nil || *got.Preconditions != (domain.ObservationPreconditions{BootRevision: 10, WatermarkRevision: 0}) {
		t.Fatalf("first snapshot preconditions: %#v, %v", got, err)
	}
}

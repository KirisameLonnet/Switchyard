package etcd

import (
	"encoding/json"
	"errors"
	"net/netip"
	"testing"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func ruleSourceRefreshFixture(t *testing.T) (inventoryAuthorityFixture, domain.IPRuleSourceVersion, domain.IPRuleSourceVersion) {
	t.Helper()
	f := newInventoryAuthorityFixture(t)
	build := func(sourceID, body string) domain.IPRuleSourceVersion {
		t.Helper()
		source, err := compiler.NormalizeIPRuleSource(f.scope.TenantID, domain.IPRuleSourceVersion{
			SourceID: sourceID, GroupID: sourceID + "-group", Format: compiler.IPRuleSourceFormat,
			UpstreamVersion: "seed", UpstreamDigest: digestBytes([]byte(body)), ImportedAt: "2026-12-01T00:00:00Z",
		}, []byte(body))
		if err != nil {
			t.Fatal(err)
		}
		return source
	}
	first := build("chnroutes", "1.0.1.0/24\n1.0.2.0/23\n")
	second := build("steam", "203.0.113.0/24\n")
	registration := domain.ObjectLibrarySourcesRegistration{SchemaVersion: domain.ObjectLibrarySourcesVersion,
		TenantID: f.scope.TenantID, LibraryID: "library-a", Generation: 1,
		Sources: domain.IPRuleSourceSnapshot{SchemaVersion: compiler.IPRuleSourcesCompileSchema, TenantID: f.scope.TenantID,
			Sources: []domain.IPRuleSourceVersion{first, second}}}
	raw, err := json.Marshal(registration)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.RegisterObjectLibrarySources(f.ctx, raw); err != nil {
		t.Fatal(err)
	}
	return f, first, second
}

func TestRuleSourceRefreshPublishesNextGenerationAndKeepsOtherSources(t *testing.T) {
	f, first, second := ruleSourceRefreshFixture(t)
	updated, err := compiler.NormalizeIPRuleSource(f.scope.TenantID, domain.IPRuleSourceVersion{
		SourceID: first.SourceID, GroupID: first.GroupID, Format: compiler.IPRuleSourceFormat,
		UpstreamVersion: "refresh-20261210", UpstreamDigest: digestBytes([]byte("1.0.1.0/24\n")), ImportedAt: "2026-12-10T00:00:00Z",
	}, []byte("1.0.1.0/24\n"))
	if err != nil {
		t.Fatal(err)
	}
	generation, err := f.store.PublishRuleSourceVersion(f.ctx, f.scope.TenantID, "library-a", updated, 1)
	if err != nil || generation != 2 {
		t.Fatalf("publish refreshed source: %d %v", generation, err)
	}
	registration, err := f.store.RuleSourceRegistration(f.ctx, f.scope.TenantID, "library-a")
	if err != nil || registration.Generation != 2 || len(registration.Sources.Sources) != 2 {
		t.Fatalf("published registration: %+v %v", registration, err)
	}
	if registration.Sources.Sources[0].UpstreamVersion != "refresh-20261210" || registration.Sources.Sources[1].UpstreamDigest != second.UpstreamDigest || registration.Sources.Sources[1].SourceID != second.SourceID {
		t.Fatalf("unrelated source changed: %+v", registration.Sources.Sources)
	}
	if _, err := f.store.PublishRuleSourceVersion(f.ctx, f.scope.TenantID, "library-a", updated, 1); !errors.Is(err, domain.ErrRuleSourceRefreshConflict) {
		t.Fatalf("stale generation published: %v", err)
	}
	unregistered := updated
	unregistered.SourceID = "unknown"
	if _, err := f.store.PublishRuleSourceVersion(f.ctx, f.scope.TenantID, "library-a", unregistered, 2); err == nil {
		t.Fatal("an unregistered source was introduced by refresh")
	}
}

func TestRuleSourceRefreshRecordUsesRevisionCompareAndSwap(t *testing.T) {
	f, first, _ := ruleSourceRefreshFixture(t)
	scope := domain.RuleSourceRefreshScope{TenantID: f.scope.TenantID, LibraryID: "library-a", SourceID: first.SourceID}
	record, revision, err := f.store.LookupRuleSourceRefresh(f.ctx, scope)
	if err != nil || revision != 0 || record.LastAttempt != nil {
		t.Fatalf("initial refresh record: %+v %d %v", record, revision, err)
	}
	record.LastAttempt = &domain.RuleSourceRefreshAttempt{At: "2026-12-10T00:00:00Z", Outcome: domain.RuleSourceRefreshPending,
		SourceURL: "https://example.com/chnroutes.txt", Sha256: first.UpstreamDigest, Prefixes: len(first.Prefixes)}
	if err := f.store.SaveRuleSourceRefresh(f.ctx, record, revision); err != nil {
		t.Fatal(err)
	}
	stored, next, err := f.store.LookupRuleSourceRefresh(f.ctx, scope)
	if err != nil || next == 0 || stored.LastAttempt == nil || stored.LastAttempt.Prefixes != 2 {
		t.Fatalf("stored refresh record: %+v %d %v", stored, next, err)
	}
	if err := f.store.SaveRuleSourceRefresh(f.ctx, record, revision); !errors.Is(err, domain.ErrRuleSourceRefreshConflict) {
		t.Fatalf("stale refresh revision overwrote a record: %v", err)
	}
}

func TestRuleSourceRefreshLeaseHasOneHolder(t *testing.T) {
	f, _, _ := ruleSourceRefreshFixture(t)
	first, err := f.store.NewRuleSourceRefreshLease("replica-a", 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	second, err := f.store.NewRuleSourceRefreshLease("replica-b", 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	leader, err := first.TryLead(f.ctx)
	if err != nil || !leader {
		t.Fatalf("first lease attempt: %v %v", leader, err)
	}
	if follower, err := second.TryLead(f.ctx); err != nil || follower {
		t.Fatalf("second replica did not remain a follower: %v %v", follower, err)
	}
	if renewed, err := first.TryLead(f.ctx); err != nil || !renewed {
		t.Fatalf("lease renewal: %v %v", renewed, err)
	}
	if err := first.Resign(f.ctx); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		leader, err := second.TryLead(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if leader {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("follow-up replica never acquired the released lease")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestRuleSourceRefreshRejectsInvalidLeaseSettings(t *testing.T) {
	f, _, _ := ruleSourceRefreshFixture(t)
	for _, ttl := range []time.Duration{time.Second, 10 * time.Minute} {
		if _, err := f.store.NewRuleSourceRefreshLease("replica", ttl); err == nil {
			t.Fatalf("lease lifetime %s accepted", ttl)
		}
	}
	if _, err := f.store.NewRuleSourceRefreshLease("", 30*time.Second); err == nil {
		t.Fatal("empty lease holder accepted")
	}
}

func TestRuleSourceRefreshRecordValidation(t *testing.T) {
	scope := domain.RuleSourceRefreshScope{TenantID: "tenant", LibraryID: "library", SourceID: "chnroutes"}
	prefix := netip.MustParsePrefix("1.0.1.0/24")
	valid := domain.RuleSourceRefreshRecord{SchemaVersion: domain.RuleSourceRefreshSchema, Scope: scope,
		Candidate: &domain.RuleSourceRefreshCandidate{StagedAt: "2026-12-10T00:00:00Z", Diff: domain.RuleSourceRefreshDiff{Added: 1},
			Source: domain.IPRuleSourceVersion{SourceID: "chnroutes", GroupID: "group", Format: compiler.IPRuleSourceFormat,
				UpstreamVersion: "refresh-1", UpstreamDigest: digestBytes([]byte("1.0.1.0/24\n")), ImportedAt: "2026-12-10T00:00:00Z",
				Prefixes: []netip.Prefix{prefix}}}}
	if !valid.Valid() {
		t.Fatal("valid refresh record rejected")
	}
	for name, mutate := range map[string]func(*domain.RuleSourceRefreshRecord){
		"wrong schema":      func(r *domain.RuleSourceRefreshRecord) { r.SchemaVersion = "other" },
		"empty scope":       func(r *domain.RuleSourceRefreshRecord) { r.Scope.LibraryID = "" },
		"mismatched source": func(r *domain.RuleSourceRefreshRecord) { r.Candidate.Source.SourceID = "steam" },
		"unsorted prefixes": func(r *domain.RuleSourceRefreshRecord) {
			r.Candidate.Source.Prefixes = []netip.Prefix{netip.MustParsePrefix("1.0.2.0/24"), prefix}
		},
		"negative diff": func(r *domain.RuleSourceRefreshRecord) { r.Candidate.Diff.Removed = -1 },
	} {
		record := valid
		candidate := *valid.Candidate
		candidate.Source.Prefixes = append([]netip.Prefix(nil), valid.Candidate.Source.Prefixes...)
		record.Candidate = &candidate
		mutate(&record)
		if record.Valid() {
			t.Fatalf("%s record accepted", name)
		}
	}
}

package rulesourcerefresh

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"switchyard/internal/adapters/rulesource"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// memoryStore implements the refresh Store over memory with the same
// generation-conflict semantics as the etcd adapter.
type memoryStore struct {
	mu           sync.Mutex
	generation   uint64
	sources      []domain.IPRuleSourceVersion
	records      map[domain.RuleSourceRefreshScope]domain.RuleSourceRefreshRecord
	revisions    map[domain.RuleSourceRefreshScope]int64
	published    []domain.IPRuleSourceVersion
	saveFailures int
}

func newMemoryStore(t *testing.T, sources ...domain.IPRuleSourceVersion) *memoryStore {
	t.Helper()
	return &memoryStore{generation: 1, sources: sources, records: map[domain.RuleSourceRefreshScope]domain.RuleSourceRefreshRecord{},
		revisions: map[domain.RuleSourceRefreshScope]int64{}}
}

func (m *memoryStore) RuleSourceRegistration(context.Context, string, string) (domain.ObjectLibrarySourcesRegistration, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return domain.ObjectLibrarySourcesRegistration{SchemaVersion: domain.ObjectLibrarySourcesVersion, Generation: m.generation,
		Sources: domain.IPRuleSourceSnapshot{SchemaVersion: compiler.IPRuleSourcesCompileSchema, Sources: append([]domain.IPRuleSourceVersion(nil), m.sources...)}}, nil
}

func (m *memoryStore) LookupRuleSourceRefresh(_ context.Context, scope domain.RuleSourceRefreshScope) (domain.RuleSourceRefreshRecord, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	record, ok := m.records[scope]
	if !ok {
		return domain.RuleSourceRefreshRecord{SchemaVersion: domain.RuleSourceRefreshSchema, Scope: scope}, 0, nil
	}
	return record, m.revisions[scope], nil
}

func (m *memoryStore) SaveRuleSourceRefresh(_ context.Context, record domain.RuleSourceRefreshRecord, revision int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.revisions[record.Scope] != revision {
		return domain.ErrRuleSourceRefreshConflict
	}
	if !record.Valid() {
		return errors.New("invalid record")
	}
	m.records[record.Scope] = record
	m.revisions[record.Scope]++
	return nil
}

func (m *memoryStore) PublishRuleSourceVersion(_ context.Context, _ string, _ string, next domain.IPRuleSourceVersion, expected uint64) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.generation != expected {
		return 0, domain.ErrRuleSourceRefreshConflict
	}
	for i := range m.sources {
		if m.sources[i].SourceID == next.SourceID {
			m.sources[i] = next
			m.generation++
			m.published = append(m.published, next)
			return m.generation, nil
		}
	}
	return 0, errors.New("unregistered source")
}

func bytesReader(raw []byte) io.Reader { return bytes.NewReader(raw) }

// scriptedFetcher returns a fixed result and records the attempt count, so the
// scheduler tests can assert one fetch per due target and replica.
type scriptedFetcher struct {
	mu    sync.Mutex
	calls int
	body  []byte
	err   error
}

func (f *scriptedFetcher) FetchIP(_ context.Context, _ string, spec rulesource.IPImport) (domain.IPRuleSourceVersion, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return domain.IPRuleSourceVersion{}, f.err
	}
	source, err := rulesource.IPImport{TenantID: spec.TenantID, SourceID: spec.SourceID, GroupID: spec.GroupID,
		Format: spec.Format, UpstreamVersion: spec.UpstreamVersion, ImportedAt: spec.ImportedAt}.Decode(bytesReader(f.body))
	if err != nil {
		return domain.IPRuleSourceVersion{}, err
	}
	return source, nil
}

func (f *scriptedFetcher) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func seededSource(t *testing.T, body string) domain.IPRuleSourceVersion {
	t.Helper()
	source, err := rulesource.IPImport{TenantID: "tenant-a", SourceID: "chnroutes", GroupID: "chnroutes-group",
		Format: compiler.IPRuleSourceFormat, UpstreamVersion: "seed", ImportedAt: "2026-12-01T00:00:00Z"}.Decode(bytesReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func digestOf(body string) string {
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

func target(mode string) Target {
	return Target{TenantID: "tenant-a", LibraryID: "library-a", SourceID: "chnroutes",
		URL: "https://example.com/chnroutes.txt", Interval: time.Minute, Mode: mode, DropPercent: 50}
}

func refreshService(t *testing.T, store Store, fetcher Fetcher, now time.Time) *Service {
	t.Helper()
	service, err := New(store, fetcher)
	if err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return now }
	return service
}

const chnroutesBody = "1.0.1.0/24\n1.0.2.0/23\n1.0.4.0/22\n1.0.8.0/21\n"

func lastRecord(t *testing.T, store Store, scope domain.RuleSourceRefreshScope) domain.RuleSourceRefreshRecord {
	t.Helper()
	record, _, err := store.LookupRuleSourceRefresh(t.Context(), scope)
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func TestRefreshPublishesChangedVersionWithDiff(t *testing.T) {
	store := newMemoryStore(t, seededSource(t, chnroutesBody))
	fetcher := &scriptedFetcher{body: []byte("1.0.1.0/24\n1.0.2.0/23\n1.0.16.0/20\n")}
	service := refreshService(t, store, fetcher, time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	record, err := service.Refresh(t.Context(), target(domain.RuleSourceRefreshAuto))
	if err != nil {
		t.Fatal(err)
	}
	if record.LastAttempt == nil || record.LastAttempt.Outcome != domain.RuleSourceRefreshPublished ||
		record.LastAttempt.Generation != 2 || record.LastAttempt.Prefixes != 3 || store.generation != 2 || len(store.published) != 1 {
		t.Fatalf("published record: %+v generation=%d", record, store.generation)
	}
	if store.published[0].UpstreamDigest != digestOf("1.0.1.0/24\n1.0.2.0/23\n1.0.16.0/20\n") {
		t.Fatal("published digest does not describe the fetched body")
	}
}

func TestRefreshRetainsPreviousVersionOnEmptyOrMalformedBody(t *testing.T) {
	store := newMemoryStore(t, seededSource(t, chnroutesBody))
	fetcher := &scriptedFetcher{}
	service := refreshService(t, store, fetcher, time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))

	fetcher.body = nil
	record, err := service.Refresh(t.Context(), target(domain.RuleSourceRefreshAuto))
	if !errors.Is(err, ErrFetchRejected) || record.LastAttempt.Fault != domain.RuleSourceFaultEmpty {
		t.Fatalf("empty download: %v %+v", err, record.LastAttempt)
	}
	if store.generation != 1 || len(store.published) != 0 {
		t.Fatal("empty download changed the published source")
	}

	fetcher.body = []byte("1.0.1.0/24\nbroken\n")
	record, err = service.Refresh(t.Context(), target(domain.RuleSourceRefreshAuto))
	if !errors.Is(err, ErrFetchRejected) || record.LastAttempt.Fault != domain.RuleSourceFaultFormat {
		t.Fatalf("malformed download: %v %+v", err, record.LastAttempt)
	}
	if store.generation != 1 || store.sources[0].UpstreamDigest != digestOf(chnroutesBody) {
		t.Fatal("malformed download changed the retained version")
	}
}

func TestRefreshRejectsSharpDropAndKeepsPrevious(t *testing.T) {
	store := newMemoryStore(t, seededSource(t, chnroutesBody))
	fetcher := &scriptedFetcher{body: []byte("1.0.1.0/24\n")}
	service := refreshService(t, store, fetcher, time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	record, err := service.Refresh(t.Context(), target(domain.RuleSourceRefreshAuto))
	if !errors.Is(err, ErrFetchRejected) || record.LastAttempt.Fault != domain.RuleSourceFaultSharpDrop || record.LastAttempt.Prefixes != 0 {
		t.Fatalf("sharp drop: %v %+v", err, record.LastAttempt)
	}
	if store.generation != 1 {
		t.Fatal("sharp drop advanced the source generation")
	}
	// A drop within the registered threshold publishes.
	fetcher.body = []byte("1.0.1.0/24\n1.0.2.0/23\n")
	if _, err := service.Refresh(t.Context(), target(domain.RuleSourceRefreshAuto)); err != nil || store.generation != 2 {
		t.Fatalf("within-threshold update: %v generation=%d", err, store.generation)
	}
}

func TestRefreshReportsNetworkFailureAndKeepsPrevious(t *testing.T) {
	store := newMemoryStore(t, seededSource(t, chnroutesBody))
	fetcher := &scriptedFetcher{err: rulesource.ErrSourceFetch}
	service := refreshService(t, store, fetcher, time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	record, err := service.Refresh(t.Context(), target(domain.RuleSourceRefreshAuto))
	if !errors.Is(err, ErrFetchRejected) || record.LastAttempt.Fault != domain.RuleSourceFaultNetwork || store.generation != 1 {
		t.Fatalf("network failure: %v %+v", err, record.LastAttempt)
	}
}

func TestRefreshManualModeStagesCandidateAndConfirmPublishes(t *testing.T) {
	store := newMemoryStore(t, seededSource(t, chnroutesBody))
	fetcher := &scriptedFetcher{body: []byte("1.0.1.0/24\n1.0.2.0/23\n1.0.16.0/20\n")}
	service := refreshService(t, store, fetcher, time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	record, err := service.Refresh(t.Context(), target(domain.RuleSourceRefreshManual))
	if err != nil || record.LastAttempt.Outcome != domain.RuleSourceRefreshPending || record.Candidate == nil {
		t.Fatalf("manual fetch: %v %+v", err, record)
	}
	if record.Candidate.Diff.Added != 1 || record.Candidate.Diff.Removed != 2 || store.generation != 1 {
		t.Fatalf("candidate diff: %+v generation=%d", record.Candidate.Diff, store.generation)
	}
	if _, err := service.Confirm(t.Context(), target(domain.RuleSourceRefreshManual).Scope(), digestOf("other")); !errors.Is(err, ErrCandidateMissing) {
		t.Fatalf("confirm with unapproved digest: %v", err)
	}
	generation, err := service.Confirm(t.Context(), target(domain.RuleSourceRefreshManual).Scope(), record.Candidate.Source.UpstreamDigest)
	if err != nil || generation != 2 || store.generation != 2 {
		t.Fatalf("confirm candidate: %v generation=%d", err, generation)
	}
	if last := lastRecord(t, store, target(domain.RuleSourceRefreshManual).Scope()); last.Candidate != nil || last.LastAttempt.Outcome != domain.RuleSourceRefreshPublished {
		t.Fatalf("confirmed record: %+v", last)
	}
}

func TestRefreshTreatsCommentOnlyBodyAsEmptyButRefusesSignedSource(t *testing.T) {
	store := newMemoryStore(t, seededSource(t, chnroutesBody))
	fetcher := &scriptedFetcher{body: []byte("# only a comment\n\n")}
	service := refreshService(t, store, fetcher, time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	record, err := service.Refresh(t.Context(), target(domain.RuleSourceRefreshAuto))
	if !errors.Is(err, ErrFetchRejected) || record.LastAttempt.Fault != domain.RuleSourceFaultEmpty || store.generation != 1 {
		t.Fatalf("comment-only download: %v %+v", err, record.LastAttempt)
	}

	signed := seededSource(t, chnroutesBody)
	signed.Signer, signed.Signature = "c2lnbmVy", "c2lnbmF0dXJl"
	store = newMemoryStore(t, signed)
	fetcher = &scriptedFetcher{body: []byte("1.0.1.0/24\n")}
	service = refreshService(t, store, fetcher, time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	record, err = service.Refresh(t.Context(), target(domain.RuleSourceRefreshManual))
	if !errors.Is(err, ErrFetchRejected) || record.LastAttempt.Fault != domain.RuleSourceFaultSigned || fetcher.count() != 0 || store.generation != 1 {
		t.Fatalf("signed source refresh: %v %+v calls=%d", err, record.LastAttempt, fetcher.count())
	}
}

func TestRecordedURLDropsQueryButKeepsOrigin(t *testing.T) {
	if got := recordedURL("https://example.com/chnroutes.txt?token=secret"); got != "https://example.com/chnroutes.txt" {
		t.Fatalf("recorded URL kept a query string: %q", got)
	}
	if got := recordedURL("://bad"); got != "" {
		t.Fatalf("invalid URL recorded: %q", got)
	}
}

func TestRefreshUnchangedBodyIsNotRepublished(t *testing.T) {
	store := newMemoryStore(t, seededSource(t, chnroutesBody))
	fetcher := &scriptedFetcher{body: []byte(chnroutesBody)}
	service := refreshService(t, store, fetcher, time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	record, err := service.Refresh(t.Context(), target(domain.RuleSourceRefreshAuto))
	if err != nil || record.LastAttempt.Outcome != domain.RuleSourceRefreshUnchanged || store.generation != 1 {
		t.Fatalf("unchanged fetch: %v %+v", err, record.LastAttempt)
	}
}

func TestRefreshUnregisteredSourceIsNotPublished(t *testing.T) {
	store := newMemoryStore(t)
	fetcher := &scriptedFetcher{body: []byte(chnroutesBody)}
	service := refreshService(t, store, fetcher, time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	record, err := service.Refresh(t.Context(), target(domain.RuleSourceRefreshAuto))
	if !errors.Is(err, ErrSourceUnregistered) || fetcher.count() != 0 || store.generation != 1 {
		t.Fatalf("unregistered source: %v calls=%d", err, fetcher.count())
	}
	if record.LastAttempt == nil || record.LastAttempt.Fault != domain.RuleSourceFaultUnregistered {
		t.Fatalf("unregistered attempt: %+v", record.LastAttempt)
	}
}

func TestTargetRejectsInsecureAndCredentialedURLs(t *testing.T) {
	for _, rawURL := range []string{"http://example.com/list", "https://user:secret@example.com/list", "https://example.com/list#fragment", "https://example.com:8443/list"} {
		value := target(domain.RuleSourceRefreshAuto)
		value.URL = rawURL
		if value.Valid() {
			t.Fatalf("target accepted insecure URL %q", rawURL)
		}
	}
	value := target(domain.RuleSourceRefreshAuto)
	value.DropPercent = 0
	if value.Valid() {
		t.Fatal("target accepted an unset drop threshold")
	}
}

package rulesourcerefresh

import (
	"context"
	"sync"
	"testing"
	"time"

	"switchyard/internal/domain"
)

// memoryLeader models one shared etcd lease key: the first caller becomes the
// holder, every other identity stays a follower until the lease expires.
type memoryLeader struct {
	mu       sync.Mutex
	owner    string
	holder   string
	expires  time.Time
	now      func() time.Time
	attempts int
}

func (l *memoryLeader) TryLead(context.Context) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.attempts++
	now := l.now()
	if l.holder == "" || !now.Before(l.expires) {
		l.holder, l.expires = l.owner, now.Add(30*time.Second)
	}
	return l.holder == l.owner, nil
}

func TestSchedulerOnlyLeaderFetches(t *testing.T) {
	store := newMemoryStore(t, seededSource(t, chnroutesBody))
	fetcher := &scriptedFetcher{body: []byte(chnroutesBody)}
	service := refreshService(t, store, fetcher, time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	clock := func() time.Time { return service.stamp() }
	lease := &memoryLeader{owner: "replica-a", now: clock}
	scheduler, err := NewScheduler(service, []Target{target(domain.RuleSourceRefreshAuto)}, lease, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// Two replicas share the same lease key; the follower must not fetch.
	followerLease := &followerView{lease: lease, owner: "replica-b"}
	other, err := NewScheduler(service, []Target{target(domain.RuleSourceRefreshAuto)}, followerLease, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	other.cycle(t.Context())
	if fetcher.count() != 0 {
		t.Fatalf("a replica without the lease fetched %d times", fetcher.count())
	}
	scheduler.cycle(t.Context())
	if fetcher.count() != 1 {
		t.Fatalf("the lease holder fetched %d times", fetcher.count())
	}
	// Not due yet: the next cycle must respect the configured interval.
	scheduler.cycle(t.Context())
	if fetcher.count() != 1 {
		t.Fatalf("a not-due target was fetched: %d", fetcher.count())
	}
	// After the interval, the leader fetches again.
	service.now = func() time.Time { return time.Date(2026, 12, 10, 0, 2, 0, 0, time.UTC) }
	scheduler.cycle(t.Context())
	if fetcher.count() != 2 {
		t.Fatalf("due target was not fetched: %d", fetcher.count())
	}
}

// followerView presents the same lease key from a second replica identity.
type followerView struct {
	lease *memoryLeader
	owner string
}

func (f *followerView) TryLead(ctx context.Context) (bool, error) {
	f.lease.mu.Lock()
	held := f.lease.holder
	f.lease.mu.Unlock()
	if held == f.owner {
		return true, nil
	}
	return false, nil
}

func TestSchedulerRejectsDuplicateAndInvalidTargets(t *testing.T) {
	store := newMemoryStore(t)
	service := refreshService(t, store, &scriptedFetcher{}, time.Now())
	leader := &memoryLeader{owner: "replica", now: time.Now}
	duplicate := target(domain.RuleSourceRefreshAuto)
	if _, err := NewScheduler(service, []Target{duplicate, duplicate}, leader, time.Second); err == nil {
		t.Fatal("duplicate target accepted")
	}
	invalid := target(domain.RuleSourceRefreshAuto)
	invalid.URL = "http://example.com/list"
	if _, err := NewScheduler(service, []Target{invalid}, leader, time.Second); err == nil {
		t.Fatal("insecure target accepted")
	}
	if _, err := NewScheduler(service, []Target{duplicate}, nil, time.Second); err == nil {
		t.Fatal("scheduler without a leader accepted")
	}
}

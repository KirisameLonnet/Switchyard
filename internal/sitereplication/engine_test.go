package sitereplication

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	intentKey = "r/tenants/dA/resources/cmVz/current"
	otherKey  = "r/tenants/dA/resources/cmVz/identity"
	appendKey = "r/tenants/dA/work/w1"
	localKey  = "r/tenants/dA/auth/fence"
)

type site struct {
	store  *memStore
	rep    *Replicator
	events *eventLog
}

type eventLog struct {
	mu   sync.Mutex
	list []Event
}

func (l *eventLog) add(e Event) { l.mu.Lock(); l.list = append(l.list, e); l.mu.Unlock() }
func (l *eventLog) count(k EventKind) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, e := range l.list {
		if e.Kind == k {
			n++
		}
	}
	return n
}

func newSite(t *testing.T, name, peer string) *site {
	t.Helper()
	var tick atomic.Int64
	log := &eventLog{}
	store := newMemStore()
	rep, err := New(Config{Site: name, Peer: peer, Root: "r", OnEvent: log.add,
		Clock: func() time.Time { return time.UnixMilli(1_000_000 + tick.Add(1)) }}, store)
	if err != nil {
		t.Fatal(err)
	}
	return &site{store: store, rep: rep, events: log}
}

type pair struct {
	a, b       *site
	aToB, bToA Peer
}

func newPair(t *testing.T) *pair {
	t.Helper()
	a, b := newSite(t, "dorm", "office"), newSite(t, "office", "dorm")
	return &pair{a: a, b: b,
		aToB: LoopbackPeer{Remote: b.rep.Receiver()}, bToA: LoopbackPeer{Remote: a.rep.Receiver()}}
}

// settle runs a full reconciliation in both directions, twice, as a reconnect
// followed by the periodic one would.
func (p *pair) settle(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	for range 2 {
		if err := p.a.rep.Reconcile(ctx, p.aToB); err != nil {
			t.Fatal(err)
		}
		if err := p.b.rep.Reconcile(ctx, p.bToA); err != nil {
			t.Fatal(err)
		}
	}
}

func observe(t *testing.T, s *site, keys ...string) {
	t.Helper()
	for _, k := range keys {
		if _, err := s.rep.Observe(context.Background(), k); err != nil {
			t.Fatal(err)
		}
	}
}

func value(t *testing.T, s *site, key string) string {
	t.Helper()
	v, ok := s.store.Value(key)
	if !ok {
		return "<absent>"
	}
	return v
}

func TestCompare(t *testing.T) {
	cases := []struct {
		a, b VersionVector
		want Ordering
	}{
		{VersionVector{"a": 1}, VersionVector{"a": 1}, Equal},
		{VersionVector{}, VersionVector{}, Equal},
		{VersionVector{"a": 2}, VersionVector{"a": 1}, Dominates},
		{VersionVector{"a": 1, "b": 1}, VersionVector{"a": 1}, Dominates},
		{VersionVector{"a": 1}, VersionVector{"a": 1, "b": 1}, Dominated},
		{VersionVector{"a": 2}, VersionVector{"b": 1}, Concurrent},
		{VersionVector{"a": 2, "b": 1}, VersionVector{"a": 1, "b": 2}, Concurrent},
	}
	for _, c := range cases {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%v,%v)=%v want %v", c.a, c.b, got, c.want)
		}
	}
	if m := Merge(VersionVector{"a": 2, "b": 1}, VersionVector{"a": 1, "b": 3}); Compare(m, VersionVector{"a": 2, "b": 3}) != Equal {
		t.Fatalf("merge = %v", m)
	}
	if n := (VersionVector{"a": 5}).Next("a", 0); n["a"] != 6 {
		t.Fatalf("next = %v", n)
	}
	if n := (VersionVector{}).Next("a", 1000); n["a"] != 1000 {
		t.Fatalf("floor = %v", n)
	}
}

func TestLocalWriteAdvancesOnlyLocalComponentAndEchoIsSkipped(t *testing.T) {
	p := newPair(t)
	ctx := context.Background()
	p.a.store.Put(intentKey, "v1")
	observe(t, p.a, intentKey)
	am, _ := p.a.store.MetaOf(intentKey)
	if len(am.VV) != 1 || am.VV["dorm"] == 0 || am.Origin != "dorm" {
		t.Fatalf("meta = %+v", am)
	}
	if err := p.a.rep.Flush(ctx, p.aToB); err != nil {
		t.Fatal(err)
	}
	if got := value(t, p.b, intentKey); got != "v1" {
		t.Fatalf("peer value %q", got)
	}
	bm, _ := p.b.store.MetaOf(intentKey)
	if Compare(am.VV, bm.VV) != Equal || bm.Origin != "dorm" {
		t.Fatalf("replicated write changed the vector: %+v vs %+v", am, bm)
	}
	// The watch event of the replicated write reaches B's replicator: it must be
	// recognized as a replicated write and neither advance nor queue anything.
	observe(t, p.b, intentKey)
	after, _ := p.b.store.MetaOf(intentKey)
	if Compare(after.VV, am.VV) != Equal || after.Pending {
		t.Fatalf("echo advanced or left pending: %+v", after)
	}
	if n := p.b.rep.Status().QueuedKeys; n != 0 {
		t.Fatalf("replicated write was queued for push back: %d", n)
	}
}

func TestDominatedEntryIsDiscarded(t *testing.T) {
	p := newPair(t)
	ctx := context.Background()
	p.a.store.Put(intentKey, "v1")
	observe(t, p.a, intentKey)
	old, _, _ := p.a.rep.entryFor(ctx, intentKey)
	_ = p.a.rep.Flush(ctx, p.aToB)
	observe(t, p.b, intentKey)
	p.b.store.Put(intentKey, "v2") // B edits on top of A's version
	observe(t, p.b, intentKey)
	got, err := p.b.rep.Receive(ctx, old)
	if err != nil || got != Discarded {
		t.Fatalf("outcome %v err %v", got, err)
	}
	if v := value(t, p.b, intentKey); v != "v2" {
		t.Fatalf("value %q", v)
	}
	if got, _ := p.b.rep.Receive(ctx, old); got != Discarded {
		t.Fatal("repeat not discarded")
	}
	// B's newer version flows to A and dominates there.
	p.settle(t)
	if v := value(t, p.a, intentKey); v != "v2" {
		t.Fatalf("A did not take the dominating version: %q", v)
	}
}

func TestConcurrentChangeIsReportedAtBothSitesAndKeepsLocalVersions(t *testing.T) {
	p := newPair(t)
	ctx := context.Background()
	p.a.store.Put(intentKey, "base")
	observe(t, p.a, intentKey)
	p.settle(t)
	observe(t, p.b, intentKey)
	// Partition: both change the same object.
	p.a.store.Put(intentKey, "from-dorm")
	p.b.store.Put(intentKey, "from-office")
	observe(t, p.a, intentKey)
	observe(t, p.b, intentKey)
	p.settle(t)
	for name, s := range map[string]*site{"dorm": p.a, "office": p.b} {
		cs, err := s.rep.Conflicts(ctx)
		if err != nil || len(cs) != 1 || cs[0].Key != intentKey {
			t.Fatalf("%s conflicts %v %v", name, cs, err)
		}
		if s.events.count(EventConflictDetected) != 1 {
			t.Fatalf("%s conflict events %d", name, s.events.count(EventConflictDetected))
		}
	}
	if value(t, p.a, intentKey) != "from-dorm" || value(t, p.b, intentKey) != "from-office" {
		t.Fatalf("a site lost its own version: %q %q", value(t, p.a, intentKey), value(t, p.b, intentKey))
	}
	cs, _ := p.a.rep.Conflicts(ctx)
	if string(cs[0].Local.Value) != "from-dorm" || string(cs[0].Remote.Value) != "from-office" {
		t.Fatalf("conflict does not hold both versions: %+v", cs[0])
	}
	// More settling does not duplicate or resolve anything.
	p.settle(t)
	if cs, _ := p.a.rep.Conflicts(ctx); len(cs) != 1 {
		t.Fatalf("conflicts %v", cs)
	}
}

func TestResolutionConvergesBothSites(t *testing.T) {
	for name, res := range map[string]Resolution{
		"custom":      {Key: intentKey, Choice: Custom, Value: []byte("merged")},
		"take remote": {Key: intentKey, Choice: TakeRemote},
		"keep local":  {Key: intentKey, Choice: KeepLocal},
	} {
		t.Run(name, func(t *testing.T) {
			p := newPair(t)
			ctx := context.Background()
			p.a.store.Put(intentKey, "base")
			observe(t, p.a, intentKey)
			p.settle(t)
			observe(t, p.b, intentKey)
			p.a.store.Put(intentKey, "from-dorm")
			p.b.store.Put(intentKey, "from-office")
			observe(t, p.a, intentKey)
			observe(t, p.b, intentKey)
			p.settle(t)
			if err := p.a.rep.Resolve(ctx, res); err != nil {
				t.Fatal(err)
			}
			if err := p.a.rep.Flush(ctx, p.aToB); err != nil {
				t.Fatal(err)
			}
			observe(t, p.b, intentKey)
			observe(t, p.a, intentKey)
			p.settle(t)
			if value(t, p.a, intentKey) != value(t, p.b, intentKey) {
				t.Fatalf("not converged: %q vs %q", value(t, p.a, intentKey), value(t, p.b, intentKey))
			}
			am, _ := p.a.store.MetaOf(intentKey)
			bm, _ := p.b.store.MetaOf(intentKey)
			if Compare(am.VV, bm.VV) != Equal {
				t.Fatalf("vectors differ %v %v", am.VV, bm.VV)
			}
			for _, s := range []*site{p.a, p.b} {
				if cs, _ := s.rep.Conflicts(ctx); len(cs) != 0 {
					t.Fatalf("conflict left: %v", cs)
				}
			}
			if name == "custom" && value(t, p.b, intentKey) != "merged" {
				t.Fatalf("value %q", value(t, p.b, intentKey))
			}
		})
	}
	// A resolution based on a stale view is refused.
	p := newPair(t)
	if err := p.a.rep.Resolve(context.Background(), Resolution{Key: intentKey, Choice: KeepLocal}); !errors.Is(err, ErrNoConflict) {
		t.Fatalf("err %v", err)
	}
}

func TestDeleteAgainstConcurrentModification(t *testing.T) {
	p := newPair(t)
	ctx := context.Background()
	p.a.store.Put(intentKey, "base")
	observe(t, p.a, intentKey)
	p.settle(t)
	observe(t, p.b, intentKey)
	p.a.store.Delete(intentKey)
	p.b.store.Put(intentKey, "edited")
	observe(t, p.a, intentKey)
	observe(t, p.b, intentKey)
	p.settle(t)
	if value(t, p.a, intentKey) != "<absent>" || value(t, p.b, intentKey) != "edited" {
		t.Fatalf("values %q %q", value(t, p.a, intentKey), value(t, p.b, intentKey))
	}
	for _, s := range []*site{p.a, p.b} {
		cs, _ := s.rep.Conflicts(ctx)
		if len(cs) != 1 {
			t.Fatalf("conflicts %v", cs)
		}
	}
	cs, _ := p.a.rep.Conflicts(ctx)
	if !cs[0].Local.Tombstone || cs[0].Remote.Tombstone {
		t.Fatalf("conflict %+v", cs[0])
	}
	// Resolving to the deletion converges on absence.
	if err := p.b.rep.Resolve(ctx, Resolution{Key: intentKey, Choice: TakeRemote}); err != nil {
		t.Fatal(err)
	}
	observe(t, p.b, intentKey)
	p.settle(t)
	if value(t, p.a, intentKey) != "<absent>" || value(t, p.b, intentKey) != "<absent>" {
		t.Fatalf("not deleted: %q %q", value(t, p.a, intentKey), value(t, p.b, intentKey))
	}
}

func TestTombstoneReplicatesAndIsReclaimedOnlyAfterAck(t *testing.T) {
	p := newPair(t)
	ctx := context.Background()
	p.a.store.Put(intentKey, "v")
	observe(t, p.a, intentKey)
	p.settle(t)
	observe(t, p.b, intentKey)
	p.a.store.Delete(intentKey)
	observe(t, p.a, intentKey)
	m, _ := p.a.store.MetaOf(intentKey)
	if !m.Tombstone || m.VV["dorm"] == 0 {
		t.Fatalf("no tombstone: %+v", m)
	}
	// The peer is unreachable: the tombstone must stay.
	if err := p.a.rep.Flush(ctx, failingPeer{}); err == nil {
		t.Fatal("expected failure")
	}
	if _, ok := p.a.store.MetaOf(intentKey); !ok {
		t.Fatal("tombstone reclaimed without an acknowledgement")
	}
	if err := p.a.rep.Flush(ctx, p.aToB); err != nil {
		t.Fatal(err)
	}
	if value(t, p.b, intentKey) != "<absent>" {
		t.Fatal("deletion did not replicate")
	}
	if _, ok := p.a.store.MetaOf(intentKey); ok {
		t.Fatal("acknowledged tombstone was not reclaimed")
	}
	observe(t, p.b, intentKey)
	p.settle(t)
	if _, ok := p.b.store.MetaOf(intentKey); ok {
		t.Fatal("peer kept the tombstone after both sites agree")
	}
	// A key re-created after reclamation is not resurrected or dominated.
	p.a.store.Put(intentKey, "again")
	observe(t, p.a, intentKey)
	p.settle(t)
	if value(t, p.b, intentKey) != "again" {
		t.Fatalf("re-created key lost: %q", value(t, p.b, intentKey))
	}
}

type failingPeer struct{}

func (failingPeer) Hello(context.Context, Hello) (Hello, error)      { return Hello{}, errors.New("down") }
func (failingPeer) Push(context.Context, []Entry) ([]Result, error)  { return nil, errors.New("down") }
func (failingPeer) Summary(context.Context) ([]SummaryEntry, error)  { return nil, errors.New("down") }
func (failingPeer) Fetch(context.Context, []string) ([]Entry, error) { return nil, errors.New("down") }

func TestReconnectReconcilesBothDirections(t *testing.T) {
	p := newPair(t)
	for i, k := range []string{intentKey, otherKey} {
		p.a.store.Put(k, "a"+string(rune('0'+i)))
	}
	p.b.store.Put("r/tenants/dB/resources/b2/current", "only-b")
	observe(t, p.a, intentKey, otherKey)
	observe(t, p.b, "r/tenants/dB/resources/b2/current")
	// Nothing was pushed: the link was down.
	p.settle(t)
	if value(t, p.b, intentKey) != "a0" || value(t, p.b, otherKey) != "a1" || value(t, p.a, "r/tenants/dB/resources/b2/current") != "only-b" {
		t.Fatal("reconciliation incomplete")
	}
	for _, s := range []*site{p.a, p.b} {
		if cs, _ := s.rep.Conflicts(context.Background()); len(cs) != 0 {
			t.Fatalf("conflicts %v", cs)
		}
	}
}

func TestIdenticalConcurrentContentConvergesWithoutConflict(t *testing.T) {
	p := newPair(t)
	p.a.store.Put(intentKey, "same")
	p.b.store.Put(intentKey, "same")
	observe(t, p.a, intentKey)
	observe(t, p.b, intentKey)
	p.settle(t)
	for _, s := range []*site{p.a, p.b} {
		if cs, _ := s.rep.Conflicts(context.Background()); len(cs) != 0 {
			t.Fatalf("spurious conflict %v", cs)
		}
	}
	am, _ := p.a.store.MetaOf(intentKey)
	bm, _ := p.b.store.MetaOf(intentKey)
	if Compare(am.VV, bm.VV) != Equal {
		t.Fatalf("vectors %v %v", am.VV, bm.VV)
	}
}

func TestSiteLocalKeysAreNeverReplicated(t *testing.T) {
	p := newPair(t)
	ctx := context.Background()
	p.a.store.Put(localKey, "fence")
	p.a.store.Put("r/tenants/dA/unknown-family/x", "?")
	observe(t, p.a, localKey, "r/tenants/dA/unknown-family/x")
	p.settle(t)
	if _, ok := p.b.store.Value(localKey); ok {
		t.Fatal("local key replicated")
	}
	if _, ok := p.a.store.MetaOf(localKey); ok {
		t.Fatal("local key got a sidecar")
	}
	if out, _ := p.b.rep.Receive(ctx, Entry{Key: localKey, Value: []byte("x"), VV: VersionVector{"dorm": 1}}); out != Rejected {
		t.Fatalf("outcome %v", out)
	}
	if p.a.events.count(EventUnclassifiedKey) != 1 {
		t.Fatalf("unplaced key not reported: %d", p.a.events.count(EventUnclassifiedKey))
	}
}

func TestAppendRecordsFromBothSitesMergeWithoutConflict(t *testing.T) {
	p := newPair(t)
	// Records are keyed by site: each site only writes its own.
	ka, kb := "r/tenants/dA/work/dorm-1", "r/tenants/dA/work/office-1"
	p.a.store.Put(ka, "from-dorm")
	p.b.store.Put(kb, "from-office")
	observe(t, p.a, ka)
	observe(t, p.b, kb)
	p.settle(t)
	for _, s := range []*site{p.a, p.b} {
		if value(t, s, ka) != "from-dorm" || value(t, s, kb) != "from-office" {
			t.Fatal("append records not merged")
		}
		if cs, _ := s.rep.Conflicts(context.Background()); len(cs) != 0 {
			t.Fatalf("conflicts %v", cs)
		}
	}
}

func TestPrunedAppendRecordIsNotResurrectedNorReplicatedAsDelete(t *testing.T) {
	p := newPair(t)
	k := "r/tenants/dA/work/office-1"
	p.b.store.Put(k, "rec")
	observe(t, p.b, k)
	p.settle(t)
	observe(t, p.a, k)
	p.a.store.Delete(k) // A prunes the old record under its retention limit
	observe(t, p.a, k)
	m, _ := p.a.store.MetaOf(k)
	if !m.Tombstone || !m.LocalOnly {
		t.Fatalf("meta %+v", m)
	}
	p.settle(t)
	if _, ok := p.a.store.Value(k); ok {
		t.Fatal("pruned record came back")
	}
	if value(t, p.b, k) != "rec" {
		t.Fatal("peer lost a record because of the other site's retention")
	}
}

func TestIncompatibleProtocolIsRefusedAndReported(t *testing.T) {
	a := newSite(t, "dorm", "office")
	b := newSite(t, "office", "dorm")
	if _, err := b.rep.Hello(Hello{Site: "dorm", Protocol: ProtocolVersion + 1}); !errors.Is(err, ErrIncompatibleProtocol) {
		t.Fatalf("err %v", err)
	}
	if b.events.count(EventProtocolRefused) != 1 || !b.rep.Status().ProtocolRefused {
		t.Fatal("refusal not reported")
	}
	if _, err := b.rep.Hello(Hello{Site: "stranger", Protocol: ProtocolVersion}); !errors.Is(err, ErrWrongPeer) {
		t.Fatalf("err %v", err)
	}
	_ = a
}

func TestRunConvergesAndReportsPeerLoss(t *testing.T) {
	p := newPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, s := range []*site{p.a, p.b} {
		s.rep.cfg.RetryInterval, s.rep.cfg.HeartbeatInterval = 20*time.Millisecond, 20*time.Millisecond
	}
	var down atomic.Bool
	gate := func(peer Peer) Peer { return gatedPeer{Peer: peer, down: &down} }
	done := make(chan struct{}, 2)
	go func() { p.a.rep.Run(ctx, gate(p.aToB)); done <- struct{}{} }()
	go func() { p.b.rep.Run(ctx, gate(p.bToA)); done <- struct{}{} }()
	p.a.store.Put(intentKey, "one")
	eventually(t, func() bool { return value(t, p.b, intentKey) == "one" })
	down.Store(true)
	p.b.store.Put(otherKey, "while-down")
	eventually(t, func() bool { return p.a.events.count(EventPeerUnreachable) > 0 })
	time.Sleep(100 * time.Millisecond)
	if value(t, p.a, otherKey) != "<absent>" {
		t.Fatal("replicated across a down link")
	}
	down.Store(false)
	eventually(t, func() bool { return value(t, p.a, otherKey) == "while-down" })
	p.b.store.Delete(otherKey)
	eventually(t, func() bool { return value(t, p.a, otherKey) == "<absent>" })
	cancel()
	<-done
	<-done
	if p.a.rep.Status().Conflicts != 0 || p.b.rep.Status().Conflicts != 0 {
		t.Fatal("echo produced a conflict")
	}
}

type gatedPeer struct {
	Peer
	down *atomic.Bool
}

func (g gatedPeer) Hello(ctx context.Context, h Hello) (Hello, error) {
	if g.down.Load() {
		return Hello{}, errors.New("link down")
	}
	return g.Peer.Hello(ctx, h)
}
func (g gatedPeer) Push(ctx context.Context, e []Entry) ([]Result, error) {
	if g.down.Load() {
		return nil, errors.New("link down")
	}
	return g.Peer.Push(ctx, e)
}
func (g gatedPeer) Summary(ctx context.Context) ([]SummaryEntry, error) {
	if g.down.Load() {
		return nil, errors.New("link down")
	}
	return g.Peer.Summary(ctx)
}
func (g gatedPeer) Fetch(ctx context.Context, k []string) ([]Entry, error) {
	if g.down.Load() {
		return nil, errors.New("link down")
	}
	return g.Peer.Fetch(ctx, k)
}

func eventually(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not reached")
}

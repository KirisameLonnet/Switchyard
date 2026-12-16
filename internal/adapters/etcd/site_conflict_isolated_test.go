//go:build linux && switchyard_isolated_test

package etcd

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/siteconflict"
	"switchyard/internal/sitereplication"
)

// fencedReplSite is a site whose store carries the writer fence, so that the
// audit record of a decision goes through the same fenced transaction as every
// production write.
func newFencedReplSite(t *testing.T, name, peer string) *replSite {
	t.Helper()
	fenced, _, _ := egressSwitchStoreFixture(t)
	store := fenced.WithSiteID(name)
	sc, err := NewSiteReplicationStore(store)
	if err != nil {
		t.Fatal(err)
	}
	s := &replSite{name: name, client: store.client, store: store, sidecs: sc}
	s.rep, err = sitereplication.New(sitereplication.Config{Site: name, Peer: peer, Root: store.root,
		ReconcileInterval: 300 * time.Millisecond, RetryInterval: 50 * time.Millisecond, HeartbeatInterval: 50 * time.Millisecond,
		OnEvent: func(e sitereplication.Event) { s.mu.Lock(); s.events = append(s.events, e); s.mu.Unlock() }}, sc)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func startFencedPair(t *testing.T) (*replSite, *replSite, *link) {
	t.Helper()
	a, b := newFencedReplSite(t, "dorm", "office"), newFencedReplSite(t, "office", "dorm")
	l := &link{}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		a.rep.Run(ctx, gate{sitereplication.LoopbackPeer{Remote: b.rep.Receiver()}, l})
	}()
	go func() {
		defer wg.Done()
		b.rep.Run(ctx, gate{sitereplication.LoopbackPeer{Remote: a.rep.Receiver()}, l})
	}()
	t.Cleanup(func() { cancel(); wg.Wait() })
	return a, b, l
}

type allowAll struct{}

func (allowAll) AuthorizeCommit(_ context.Context, actor, tenant, resource string) (controller.CommitAuthorization, error) {
	snapshot := domain.AuthSnapshot{PGRevision: 7, StateDigest: strings.Repeat("a", 64), PolicyVersion: "v1", PolicyDigest: strings.Repeat("b", 64)}
	return controller.CommitAuthorization{
		Fence: domain.ObservedAuthFence{Revision: 3, Fence: domain.AuthFence{TenantID: tenant, AuthorityEpoch: "e", Generation: 1,
			Phase: domain.AuthFenceActive, Snapshot: snapshot}},
		Epoch: domain.TrustedAuthEpoch{TenantID: tenant, Epoch: "e", Revision: 3},
		Decision: domain.AuthDecisionEvidence{TenantID: tenant, ActorID: actor, ResourceID: resource, Operation: controller.CommitIntentOperation,
			AuthorityEpoch: "e", Generation: 1, Snapshot: snapshot, Verified: true, Allowed: true},
	}, nil
}

func conflictManager(t *testing.T, s *replSite) *siteconflict.Manager {
	t.Helper()
	m, err := siteconflict.NewManager(siteconflict.Config{Replication: s.rep, Authorizer: allowAll{}, Auditor: s.store,
		Events: siteconflict.NewEventLog(20), Root: s.store.root})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func openConflicts(t *testing.T, s *replSite) int {
	t.Helper()
	c, err := s.rep.Conflicts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return len(c)
}

// TestSiteConflictDecisionThroughTheServiceConvergesBothSites partitions the
// sites, edits two keys of one resource on each side, and settles the group
// through the console's manager at one site. Both sites end with the same
// content, no conflict, and the audit record of the decision on both.
func TestSiteConflictDecisionThroughTheServiceConvergesBothSites(t *testing.T) {
	a, b, l := startFencedPair(t)
	root := a.store.root
	current := root + "/tenants/" + component("t") + "/resources/" + component("r1") + "/current"
	version := root + "/tenants/" + component("t") + "/resources/" + component("r1") + "/versions/00000000000000000001"
	other := root + "/tenants/" + component("t") + "/resources/" + component("r2") + "/current"
	for _, k := range []string{current, version, other} {
		a.put(t, k, `{"base":true}`)
	}
	eventually(t, "base replicated", func() bool {
		for _, k := range []string{current, version, other} {
			if v, _ := b.get(t, k); v != `{"base":true}` {
				return false
			}
		}
		return true
	})
	time.Sleep(500 * time.Millisecond)
	l.down.Store(true)
	eventually(t, "partition noticed", func() bool {
		return a.count(sitereplication.EventPeerUnreachable) > 0 && b.count(sitereplication.EventPeerUnreachable) > 0
	})
	for _, k := range []string{current, version, other} {
		a.put(t, k, `{"site":"dorm"}`)
		office := `{"site":"office","password":"hunter2"}`
		if k == other {
			office = `{"site":"office"}`
		}
		b.put(t, k, office)
	}
	time.Sleep(300 * time.Millisecond)
	l.down.Store(false)
	eventually(t, "three conflicts at both sites", func() bool { return openConflicts(t, a) == 3 && openConflicts(t, b) == 3 })

	m := conflictManager(t, a)
	status := m.Status(t.Context())
	if !status.Enabled || status.OpenConflicts != 3 {
		t.Fatalf("status %+v", status)
	}
	page, _, _, err := m.List(t.Context(), "operator", "t", "", 10)
	if err != nil || len(page) != 2 {
		t.Fatalf("two resources conflict: %+v %v", page, err)
	}
	groupID := "tenants/" + component("t") + "/resources/" + component("r1")
	g, err := m.Get(t.Context(), "operator", "t", groupID)
	if err != nil || len(g.Keys) != 2 {
		t.Fatalf("%+v %v", g, err)
	}
	for _, k := range g.Keys {
		if strings.Contains(k.Remote.Content, "hunter2") || !k.Remote.Redacted {
			t.Fatalf("a credential reached the console view: %+v", k.Remote)
		}
	}
	// A decision against a version that has since changed is refused.
	if _, err := m.Resolve(t.Context(), "operator", siteconflict.Decision{TenantID: "t", GroupID: groupID, Choice: siteconflict.AdoptRemote,
		ExpectedVersion: strings.Repeat("0", 64), RequestID: "stale"}); !errors.Is(err, siteconflict.ErrConflictChanged) {
		t.Fatalf("stale decision: %v", err)
	}
	out, err := m.Resolve(t.Context(), "operator", siteconflict.Decision{TenantID: "t", GroupID: groupID, Choice: siteconflict.AdoptRemote,
		ExpectedVersion: g.Version, RequestID: "decide-r1"})
	if err != nil || out.Resolved != 2 || out.Remaining != 0 {
		t.Fatalf("%+v %v", out, err)
	}
	// Whole-resource consistency: both keys carry the office side at both sites.
	eventually(t, "r1 converged to one side at both sites, r2 still in conflict", func() bool {
		for _, k := range []string{current, version} {
			va, _ := a.get(t, k)
			vb, _ := b.get(t, k)
			if va != vb || !strings.Contains(va, `"office"`) {
				return false
			}
		}
		return openConflicts(t, a) == 1 && openConflicts(t, b) == 1
	})
	// The decision is a new version whose vector dominates both sides, equal at both sites.
	ma, _ := a.sidecs.ListMeta(t.Context())
	mb, _ := b.sidecs.ListMeta(t.Context())
	for _, k := range []string{current, version} {
		if sitereplication.Compare(ma[k].VV, mb[k].VV) != sitereplication.Equal {
			t.Fatalf("%s vectors differ: %v %v", k, ma[k].VV, mb[k].VV)
		}
	}
	// Rewriting the second resource settles it at both sites as well.
	g2, err := m.Get(t.Context(), "operator", "t", "tenants/"+component("t")+"/resources/"+component("r2"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Resolve(t.Context(), "operator", siteconflict.Decision{TenantID: "t", GroupID: g2.ID, Choice: siteconflict.Rewrite,
		ExpectedVersion: g2.Version, RewriteKey: g2.Keys[0].Key, RewriteContent: []byte(`{"merged":true}`), RequestID: "rewrite-r2"}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "rewrite converged", func() bool {
		va, _ := a.get(t, other)
		vb, _ := b.get(t, other)
		return va == `{"merged":true}` && vb == va && openConflicts(t, a) == 0 && openConflicts(t, b) == 0
	})
	// The audit record is an append record: written at the deciding site, merged at the peer.
	auditKey := auditResourcePrefix(root, "t", "r1") + domain.AuditOperationID(domain.AuditEvent{TenantID: "t", ResourceID: "r1",
		ActorID: "operator", RequestID: "decide-r1", Mutation: domain.AuditConflictResolution})
	eventually(t, "audit record at both sites", func() bool {
		va, _ := a.get(t, auditKey)
		vb, _ := b.get(t, auditKey)
		return va != "<absent>" && va == vb && strings.Contains(va, `"resolution":"adopt-remote"`) && strings.Contains(va, `"actor_id":"operator"`)
	})
}

func TestConflictResolutionAuditIsIdempotentAndRefusesAnotherDecisionUnderTheSameRequest(t *testing.T) {
	store, _, _ := egressSwitchStoreFixture(t)
	digest := digestBytes([]byte("x"))
	event := domain.AuditEvent{TenantID: "t", ResourceID: "r", ActorID: "operator", RequestID: "req", RequestDigest: digest,
		CandidateDigest: digest, Mutation: domain.AuditConflictResolution, Resolution: "keep-local", Result: domain.AuditCommitted,
		OccurredAt: time.Now().UTC().Format(time.RFC3339Nano)}
	event.ID = domain.AuditOperationID(event)
	if err := store.RecordConflictResolution(t.Context(), event); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordConflictResolution(t.Context(), event); err != nil {
		t.Fatalf("an exact retry is idempotent: %v", err)
	}
	other := event
	other.Resolution = "adopt-remote"
	other.OccurredAt = time.Now().UTC().Format(time.RFC3339Nano)
	if err := store.RecordConflictResolution(t.Context(), other); !errors.Is(err, controller.ErrOutcomeUnknown) {
		t.Fatalf("a different decision under one request ID must be refused: %v", err)
	}
	notResolution := event
	notResolution.Mutation = domain.AuditIntent
	if err := store.RecordConflictResolution(t.Context(), notResolution); !errors.Is(err, controller.ErrInvalidRequest) {
		t.Fatalf("only conflict resolutions are accepted: %v", err)
	}
}

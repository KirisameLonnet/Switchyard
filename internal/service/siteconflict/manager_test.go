package siteconflict

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
	"switchyard/internal/sitereplication"
)

const root = "/sy"

func comp(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func resKey(tenant, resource, leaf string) string {
	return root + "/tenants/" + comp(tenant) + "/resources/" + comp(resource) + "/" + leaf
}

func conflict(key, local, remote string) sitereplication.Conflict {
	return sitereplication.Conflict{Key: key, RemoteSite: "office", DetectedAtMS: 1_700_000_000_000,
		Local:  sitereplication.Version{Value: []byte(local), VV: sitereplication.VersionVector{"dorm": 2, "office": 1}, Origin: "dorm"},
		Remote: sitereplication.Version{Value: []byte(remote), VV: sitereplication.VersionVector{"dorm": 1, "office": 2}, Origin: "office"}}
}

type fakeReplication struct {
	mu        sync.Mutex
	conflicts []sitereplication.Conflict
	resolved  []sitereplication.Resolution
	failAt    int // 1-based Resolve call that returns failErr
	failErr   error
	status    sitereplication.Status
}

func (f *fakeReplication) Conflicts(context.Context) ([]sitereplication.Conflict, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sitereplication.Conflict(nil), f.conflicts...), nil
}

func (f *fakeReplication) Resolve(_ context.Context, r sitereplication.Resolution) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failAt != 0 && len(f.resolved)+1 == f.failAt {
		return f.failErr
	}
	f.resolved = append(f.resolved, r)
	for i, c := range f.conflicts {
		if c.Key == r.Key {
			f.conflicts = append(f.conflicts[:i], f.conflicts[i+1:]...)
			break
		}
	}
	return nil
}

func (f *fakeReplication) Status() sitereplication.Status { return f.status }

type fakeAuthz struct {
	err   error
	calls [][3]string
}

func (a *fakeAuthz) AuthorizeCommit(_ context.Context, actor, tenant, resource string) (controller.CommitAuthorization, error) {
	a.calls = append(a.calls, [3]string{actor, tenant, resource})
	if a.err != nil {
		return controller.CommitAuthorization{}, a.err
	}
	return allowedGrant(actor, tenant, resource), nil
}

type fakeAudit struct {
	events []domain.AuditEvent
	err    error
}

func (a *fakeAudit) RecordConflictResolution(_ context.Context, e domain.AuditEvent) error {
	if a.err != nil {
		return a.err
	}
	a.events = append(a.events, e)
	return nil
}

type fixture struct {
	rep   *fakeReplication
	authz *fakeAuthz
	audit *fakeAudit
	m     *Manager
}

func newFixture(t *testing.T, conflicts ...sitereplication.Conflict) *fixture {
	t.Helper()
	f := &fixture{rep: &fakeReplication{conflicts: conflicts}, authz: &fakeAuthz{}, audit: &fakeAudit{}}
	m, err := NewManager(Config{Replication: f.rep, Authorizer: f.authz, Auditor: f.audit, Events: NewEventLog(10), Root: root,
		Clock: func() time.Time { return time.Unix(1_700_000_100, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	f.m = m
	return f
}

func chain(tenant, resource string) []sitereplication.Conflict {
	return []sitereplication.Conflict{
		conflict(resKey(tenant, resource, "current"), `{"revision":3}`, `{"revision":3,"x":1}`),
		conflict(resKey(tenant, resource, "versions/00000000000000000003"), `{"body":"local"}`, `{"body":"remote"}`),
		conflict(resKey(tenant, resource, "identity"), `{"id":"a"}`, `{"id":"b"}`),
		conflict(resKey(tenant, resource, "work-index/00000000000000000003"), `{"w":"l"}`, `{"w":"r"}`),
	}
}

func TestConflictsOfOneResourceAreGroupedAndPaged(t *testing.T) {
	all := append(chain("t1", "r1"), chain("t1", "r2")...)
	all = append(all, conflict(root+"/tenants/"+comp("t1")+"/policy-packages/p1/meta", `{"a":1}`, `{"a":2}`),
		conflict(resKey("t2", "other", "current"), `{}`, `{"x":1}`),
		conflict("/elsewhere/tenants/x/current", `1`, `2`))
	f := newFixture(t, all...)
	page, next, hidden, err := f.m.List(t.Context(), "alice", "t1", "", 2)
	if err != nil || hidden != 0 || len(page) != 2 || next == "" {
		t.Fatalf("page=%v next=%q hidden=%d err=%v", page, next, hidden, err)
	}
	// Order is by group ID: the standalone key sorts before the two resources.
	if page[0].Kind != "key" || page[0].KeyCount != 1 || page[1].KeyCount != 4 || page[1].Kind != "resource" || page[1].ResourceID != "r1" || len(page[1].Keys) != 0 {
		t.Fatalf("group not folded: %+v", page)
	}
	rest, next2, _, err := f.m.List(t.Context(), "alice", "t1", next, 2)
	if err != nil || next2 != "" || len(rest) != 1 || rest[0].ResourceID != "r2" || rest[0].KeyCount != 4 {
		t.Fatalf("second page: %+v %q %v", rest, next2, err)
	}
	ids := map[string]bool{}
	for _, g := range append(page, rest...) {
		ids[g.ID] = true
		if g.TenantID != "t1" {
			t.Fatalf("another tenant's group listed: %+v", g)
		}
	}
	if len(ids) != 3 {
		t.Fatalf("want r1, r2 and the standalone key, got %v", ids)
	}
	for _, c := range f.authz.calls {
		if c[1] != "t1" {
			t.Fatalf("authorized against the wrong tenant: %v", c)
		}
	}
}

func TestGroupDetailShowsBothSidesAndRewriteRules(t *testing.T) {
	f := newFixture(t, chain("t1", "r1")...)
	id := "tenants/" + comp("t1") + "/resources/" + comp("r1")
	g, err := f.m.Get(t.Context(), "alice", "t1", id)
	if err != nil || len(g.Keys) != 4 || len(g.Version) != 64 {
		t.Fatalf("%+v %v", g, err)
	}
	for _, k := range g.Keys {
		if k.Rewritable != (k.Role == "current") {
			t.Fatalf("only current of a multi-key group may be rewritten: %+v", k)
		}
		if k.Local.Digest == k.Remote.Digest || k.Local.Content == "" || k.Remote.Origin != "office" || k.Local.VV["dorm"] != 2 {
			t.Fatalf("both sides must be shown: %+v", k)
		}
	}
	if _, err := f.m.Get(t.Context(), "alice", "other-tenant", id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a group is addressed within its own tenant: %v", err)
	}
}

func TestWholeGroupDecisionTakesTheSameSideForEveryKeyAndDecidesCurrentLast(t *testing.T) {
	for _, tc := range []struct {
		choice Choice
		want   sitereplication.Choice
	}{{KeepLocal, sitereplication.KeepLocal}, {AdoptRemote, sitereplication.TakeRemote}} {
		f := newFixture(t, chain("t1", "r1")...)
		id := "tenants/" + comp("t1") + "/resources/" + comp("r1")
		g, _ := f.m.Get(t.Context(), "alice", "t1", id)
		out, err := f.m.Resolve(t.Context(), "alice", Decision{TenantID: "t1", GroupID: id, Choice: tc.choice, ExpectedVersion: g.Version, RequestID: "req-1"})
		if err != nil || out.Resolved != 4 || out.Remaining != 0 || out.AuditEventID == "" {
			t.Fatalf("%s: %+v %v", tc.choice, out, err)
		}
		if len(f.rep.resolved) != 4 {
			t.Fatalf("resolved %d keys", len(f.rep.resolved))
		}
		for _, r := range f.rep.resolved {
			if r.Choice != tc.want || len(r.ExpectRemote) == 0 {
				t.Fatalf("%s: inconsistent resolution %+v", tc.choice, r)
			}
		}
		if !strings.HasSuffix(f.rep.resolved[3].Key, "/current") {
			t.Fatalf("current must be decided last: %v", f.rep.resolved[3].Key)
		}
		if len(f.audit.events) != 1 || f.audit.events[0].Result != domain.AuditCommitted || f.audit.events[0].Resolution != string(tc.choice) ||
			f.audit.events[0].ActorID != "alice" || f.audit.events[0].ResourceID != "r1" || f.audit.events[0].CandidateDigest != g.Version {
			t.Fatalf("audit: %+v", f.audit.events)
		}
		if !f.audit.events[0].Valid() {
			t.Fatal("audit event is not valid")
		}
	}
}

func TestStaleDecisionIsRefusedAndAudited(t *testing.T) {
	f := newFixture(t, chain("t1", "r1")...)
	id := "tenants/" + comp("t1") + "/resources/" + comp("r1")
	g, _ := f.m.Get(t.Context(), "alice", "t1", id)
	// The peer wrote again while the operator looked: the remote version changed.
	f.rep.conflicts[0].Remote.VV = sitereplication.VersionVector{"dorm": 1, "office": 3}
	_, err := f.m.Resolve(t.Context(), "alice", Decision{TenantID: "t1", GroupID: id, Choice: KeepLocal, ExpectedVersion: g.Version})
	if !errors.Is(err, ErrConflictChanged) {
		t.Fatalf("got %v", err)
	}
	if len(f.rep.resolved) != 0 {
		t.Fatal("a stale decision must not touch any key")
	}
	if len(f.audit.events) != 1 || f.audit.events[0].Result != domain.AuditRejected || f.audit.events[0].Fault.Code != "conflict-changed" {
		t.Fatalf("audit: %+v", f.audit.events)
	}
}

func TestReplicatorRefusalMidwayIsReportedAsPartial(t *testing.T) {
	f := newFixture(t, chain("t1", "r1")...)
	f.rep.failAt, f.rep.failErr = 3, sitereplication.ErrConflictChanged
	id := "tenants/" + comp("t1") + "/resources/" + comp("r1")
	g, _ := f.m.Get(t.Context(), "alice", "t1", id)
	out, err := f.m.Resolve(t.Context(), "alice", Decision{TenantID: "t1", GroupID: id, Choice: AdoptRemote, ExpectedVersion: g.Version})
	if !errors.Is(err, ErrConflictChanged) || out.Resolved != 2 || out.Remaining != 2 {
		t.Fatalf("%+v %v", out, err)
	}
	if len(f.audit.events) != 1 || f.audit.events[0].Fault.Code != "partial-resolution" {
		t.Fatalf("audit: %+v", f.audit.events)
	}
}

func TestForbiddenCallerChangesNothingAndIsAudited(t *testing.T) {
	f := newFixture(t, chain("t1", "r1")...)
	f.authz.err = controller.ErrForbidden
	id := "tenants/" + comp("t1") + "/resources/" + comp("r1")
	_, err := f.m.Resolve(t.Context(), "mallory", Decision{TenantID: "t1", GroupID: id, Choice: KeepLocal, ExpectedVersion: strings.Repeat("a", 64)})
	if !errors.Is(err, controller.ErrForbidden) || len(f.rep.resolved) != 0 {
		t.Fatalf("%v %v", err, f.rep.resolved)
	}
	if len(f.audit.events) != 1 || f.audit.events[0].Fault.Code != "permission-denied" || f.audit.events[0].ActorID != "mallory" {
		t.Fatalf("audit: %+v", f.audit.events)
	}
	if _, err := f.m.Get(t.Context(), "mallory", "t1", id); !errors.Is(err, controller.ErrForbidden) {
		t.Fatalf("detail must be refused too: %v", err)
	}
	page, _, hidden, err := f.m.List(t.Context(), "mallory", "t1", "", 10)
	if err != nil || len(page) != 0 || hidden != 1 {
		t.Fatalf("a list shows only what the caller may decide: %v %d %v", page, hidden, err)
	}
}

func TestDecisionAppliedButUnrecordedIsReported(t *testing.T) {
	f := newFixture(t, conflict(resKey("t1", "r1", "current"), `{"a":1}`, `{"a":2}`))
	f.audit.err = errors.New("etcd down")
	id := "tenants/" + comp("t1") + "/resources/" + comp("r1")
	g, _ := f.m.Get(t.Context(), "alice", "t1", id)
	_, err := f.m.Resolve(t.Context(), "alice", Decision{TenantID: "t1", GroupID: id, Choice: KeepLocal, ExpectedVersion: g.Version})
	if !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("got %v", err)
	}
}

func TestCredentialsAreNeverReturned(t *testing.T) {
	// The PEM header is split so the workspace credential scan does not flag this fixture.
	secret := `{"name":"egress","password":"hunter2","nested":{"apiKey":"abc123","list":[{"privateKey":"zzz"}]},"pem":"-----BEGIN ` + "PRIVATE KEY-----" + `\nMIIE"}`
	f := newFixture(t, conflict(resKey("t1", "r1", "current"), secret, `{"name":"egress","password":"other"}`))
	id := "tenants/" + comp("t1") + "/resources/" + comp("r1")
	g, err := f.m.Get(t.Context(), "alice", "t1", id)
	if err != nil {
		t.Fatal(err)
	}
	k := g.Keys[0]
	for _, shown := range []string{k.Local.Content, k.Remote.Content} {
		for _, leaked := range []string{"hunter2", "abc123", "zzz", "MIIE", "other"} {
			if strings.Contains(shown, leaked) {
				t.Fatalf("%q leaked in %s", leaked, shown)
			}
		}
		if !strings.Contains(shown, RedactionMarker) {
			t.Fatalf("redaction not marked: %s", shown)
		}
	}
	if !k.Local.Redacted || !k.Remote.Redacted || !strings.Contains(k.Local.Content, `"name": "egress"`) {
		t.Fatalf("non-credential fields stay visible: %+v", k.Local)
	}
	// Such a key cannot be rewritten from the console, so the marker can never be written back.
	_, err = f.m.Resolve(t.Context(), "alice", Decision{TenantID: "t1", GroupID: id, Choice: Rewrite, ExpectedVersion: g.Version,
		RewriteKey: k.Key, RewriteContent: []byte(`{"name":"egress"}`)})
	if !errors.Is(err, ErrNotRewritable) || len(f.rep.resolved) != 0 {
		t.Fatalf("got %v", err)
	}
	if o := Redact([]byte("\x00\x01binary-secret")); !o.Redacted || strings.Contains(o.Content, "secret") {
		t.Fatalf("opaque content must not be shown: %+v", o)
	}
	if o := Redact([]byte("42")); o.Content != "42" || o.Redacted {
		t.Fatalf("a bare number is shown: %+v", o)
	}
}

func TestRewriteIsLimitedToOneKeyAndCleanContent(t *testing.T) {
	f := newFixture(t, chain("t1", "r1")...)
	id := "tenants/" + comp("t1") + "/resources/" + comp("r1")
	g, _ := f.m.Get(t.Context(), "alice", "t1", id)
	var current, version string
	for _, k := range g.Keys {
		switch k.Role {
		case "current":
			current = k.Key
		case "version":
			version = k.Key
		}
	}
	refused := func(key, content string) {
		t.Helper()
		_, err := f.m.Resolve(t.Context(), "alice", Decision{TenantID: "t1", GroupID: id, Choice: Rewrite, ExpectedVersion: g.Version,
			RewriteKey: key, RewriteContent: []byte(content)})
		if !errors.Is(err, ErrNotRewritable) {
			t.Fatalf("%s %q: got %v", key, content, err)
		}
	}
	refused(version, `{"x":1}`)             // a version of a multi-key group
	refused("tenants/zzz/other", `{"x":1}`) // not in the group
	refused(current, `not json`)            // the existing versions are JSON
	refused(current, `{"token":"abc"}`)     // credentials cannot be introduced
	refused(current, `{"a":"[已隐去]"}`)       // nor the redaction marker
	if len(f.rep.resolved) != 0 {
		t.Fatal("refused rewrites must not write")
	}
	out, err := f.m.Resolve(t.Context(), "alice", Decision{TenantID: "t1", GroupID: id, Choice: Rewrite, ExpectedVersion: g.Version,
		RewriteKey: current, RewriteContent: []byte("{ \"revision\": 4 }")})
	if err != nil || out.Resolved != 1 || out.Remaining != 3 {
		t.Fatalf("%+v %v", out, err)
	}
	r := f.rep.resolved[0]
	if r.Choice != sitereplication.Custom || string(r.Value) != `{"revision":4}` || !strings.HasSuffix(r.Key, "/current") || r.Delete {
		t.Fatalf("%+v", r)
	}
	if f.audit.events[len(f.audit.events)-1].Resolution != "rewrite" {
		t.Fatalf("%+v", f.audit.events)
	}
}

func TestSingleKeyGroupMayBeRewritten(t *testing.T) {
	f := newFixture(t, conflict(root+"/tenants/"+comp("t1")+"/policy-packages/p1/meta", `{"a":1}`, `{"a":2}`))
	id := "tenants/" + comp("t1") + "/policy-packages/p1/meta"
	g, err := f.m.Get(t.Context(), "alice", "t1", id)
	if err != nil || g.Kind != "key" || !g.Keys[0].Rewritable {
		t.Fatalf("%+v %v", g, err)
	}
	if f.authz.calls[0][2] != "t1" {
		t.Fatalf("a tenant level key is authorized on the tenant: %v", f.authz.calls)
	}
}

func TestDisabledDeploymentSaysSo(t *testing.T) {
	m, err := NewManager(Config{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := m.List(t.Context(), "a", "t", "", 10); !errors.Is(err, ErrDisabled) {
		t.Fatal(err)
	}
	if _, err := m.Get(t.Context(), "a", "t", "tenants/x"); !errors.Is(err, ErrDisabled) {
		t.Fatal(err)
	}
	if _, err := m.Resolve(t.Context(), "a", Decision{Choice: KeepLocal}); !errors.Is(err, ErrDisabled) {
		t.Fatal(err)
	}
	svc, err := New(okAuth{}, m)
	if err != nil {
		t.Fatal(err)
	}
	list, err := svc.ListSiteConflicts(t.Context(), &v1.ListSiteConflictsRequest{TenantId: "t"})
	if err != nil || list.Enabled || len(list.Groups) != 0 {
		t.Fatalf("a disabled deployment is not an empty list: %+v %v", list, err)
	}
	st, err := svc.GetSiteReplicationStatus(t.Context(), &v1.GetSiteReplicationStatusRequest{})
	if err != nil || st.Enabled {
		t.Fatalf("%+v %v", st, err)
	}
	if _, err := svc.GetSiteConflict(t.Context(), &v1.GetSiteConflictRequest{TenantId: "t", GroupId: "tenants/x"}); err == nil || !strings.Contains(err.Error(), "SITE_REPLICATION_DISABLED") {
		t.Fatalf("got %v", err)
	}
}

type okAuth struct{}

func (okAuth) Authenticate(context.Context) (inventory.Principal, error) {
	return inventory.Principal{ID: "alice"}, nil
}

func TestServiceMapsDecisionsAndReportsStatus(t *testing.T) {
	f := newFixture(t, chain("t1", "r1")...)
	f.rep.status = sitereplication.Status{Site: "dorm", Peer: "office", Connected: true, LastContact: time.Unix(1_700_000_000, 0), QueuedKeys: 2}
	f.m.cfg.Events.Record(sitereplication.Event{Kind: sitereplication.EventConflictDetected, Key: resKey("t1", "r1", "current"), Detail: "concurrent", At: time.Unix(1_700_000_050, 0)})
	svc, _ := New(okAuth{}, f.m)
	st, err := svc.GetSiteReplicationStatus(t.Context(), &v1.GetSiteReplicationStatusRequest{})
	if err != nil || !st.Enabled || st.OpenConflicts != 4 || !st.Connected || st.PeerSiteId != "office" || len(st.RecentEvents) != 1 || st.RecentEvents[0].Kind != "conflict_detected" {
		t.Fatalf("%+v %v", st, err)
	}
	id := "tenants/" + comp("t1") + "/resources/" + comp("r1")
	detail, err := svc.GetSiteConflict(t.Context(), &v1.GetSiteConflictRequest{TenantId: "t1", GroupId: id})
	if err != nil || len(detail.Keys) != 4 || detail.Keys[0].Local.VersionVector["dorm"] != 2 {
		t.Fatalf("%+v %v", detail, err)
	}
	bad := []*v1.ResolveSiteConflictRequest{
		{TenantId: "t1", GroupId: id, ExpectedVersion: detail.Version}, // no choice
		{TenantId: "t1", GroupId: id, Choice: v1.SiteConflictChoice_SITE_CONFLICT_CHOICE_KEEP_LOCAL, ExpectedVersion: "short"},
		{TenantId: "t1", GroupId: id, Choice: v1.SiteConflictChoice_SITE_CONFLICT_CHOICE_REWRITE, ExpectedVersion: detail.Version},
		{TenantId: "t1", GroupId: id, Choice: v1.SiteConflictChoice_SITE_CONFLICT_CHOICE_KEEP_LOCAL, ExpectedVersion: detail.Version, RewriteContent: "{}"},
	}
	for i, req := range bad {
		if _, err := svc.ResolveSiteConflict(t.Context(), req); err == nil || !strings.Contains(err.Error(), "INVALID_REQUEST") {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	stale := strings.Repeat("0", 64)
	if _, err := svc.ResolveSiteConflict(t.Context(), &v1.ResolveSiteConflictRequest{TenantId: "t1", GroupId: id,
		Choice: v1.SiteConflictChoice_SITE_CONFLICT_CHOICE_ADOPT_REMOTE, ExpectedVersion: stale}); err == nil || !strings.Contains(err.Error(), "CONFLICT_CHANGED") {
		t.Fatalf("a concurrent decision is refused: %v", err)
	}
	resp, err := svc.ResolveSiteConflict(t.Context(), &v1.ResolveSiteConflictRequest{TenantId: "t1", GroupId: id,
		Choice: v1.SiteConflictChoice_SITE_CONFLICT_CHOICE_ADOPT_REMOTE, ExpectedVersion: detail.Version, RequestId: "req-9"})
	if err != nil || resp.ResolvedKeys != 4 || resp.AuditEventId == "" {
		t.Fatalf("%+v %v", resp, err)
	}
	if _, err := New(nil, f.m); err == nil {
		t.Fatal("an authenticator is required")
	}
}

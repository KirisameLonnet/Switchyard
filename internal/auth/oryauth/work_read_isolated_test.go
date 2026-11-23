//go:build switchyard_isolated_test

package oryauth

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/protobuf/encoding/protojson"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	workservice "switchyard/internal/service/work"
)

// A synthetic read grant, intentionally distinct from the commit policy.
// It does not represent production RBAC, session revocation or epoch trust.
type isolatedWorkGrant struct {
	actor string
	base  controller.CommitAuthorization
}

func (g isolatedWorkGrant) AuthorizeWorkRead(_ context.Context, actor, tenant, resource string) (controller.CommitAuthorization, error) {
	if actor != g.actor || tenant != "tenant-a" || resource != "resource-a" {
		return controller.CommitAuthorization{}, controller.ErrForbidden
	}
	grant := g.base
	f := grant.Fence.Fence
	grant.Decision = domain.AuthDecisionEvidence{TenantID: tenant, ActorID: actor, ResourceID: resource, Operation: controller.WorkReadOperation, AuthorityEpoch: f.AuthorityEpoch, Generation: f.Generation, Snapshot: f.Snapshot, Verified: true, Allowed: true}
	return grant, nil
}

// This test uses an independently created isolated etcd. Authentication is a
// real Ory session, whereas the explicit work-read authorization is synthetic.
func runIsolatedWorkRead(t *testing.T, auth *Authenticator, actor, cookie string) {
	t.Helper()
	evaluator, snap := isolatedPolicy(t, actor)
	f, err := etcd.NewIsolated524(snap)
	if err != nil {
		t.Fatal("isolated work fixture unavailable")
	}
	defer f.Close()
	commit, err := controller.NewCommitService(f.Store, isolatedGrant{evaluator: evaluator, base: f.Grant, expected: snap})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	committed, err := commit.Submit(ctx, controller.CommitRequest{TenantID: "tenant-a", ResourceID: "resource-a", ActorID: actor, RequestID: "work-test", IdempotencyKey: "work-query", Precondition: controller.CreateIfAbsent, Content: []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","defaultAction":{"kind":"block"},"rules":[],"addressGroups":[]}`)})
	if err != nil || committed.WorkID == "" || committed.Revision != 1 {
		t.Fatal("isolated work seed failed")
	}
	store, ok := f.Store.(controller.WorkReadStore)
	if !ok {
		t.Fatal("work store unavailable")
	}
	query, err := controller.NewWorkQueryService(store, isolatedWorkGrant{actor: actor, base: f.Grant})
	if err != nil {
		t.Fatal(err)
	}
	service, err := workservice.New(auth, query)
	if err != nil {
		t.Fatal(err)
	}
	app := khttp.NewServer()
	if err = workservice.RegisterHTTP(app, service); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(app)
	defer server.Close()
	call := func(tenant, resource, id string, withCookie bool) (int, []byte) {
		t.Helper()
		values := url.Values{"tenantId": {tenant}, "resourceId": {resource}, "workId": {id}}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/v1/commit-work?"+values.Encode(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if withCookie {
			req.Header.Set("Cookie", cookie)
		}
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal("isolated work request failed")
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
		if err != nil {
			t.Fatal("isolated work response failed")
		}
		return resp.StatusCode, body
	}
	before, err := f.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	code, body := call("tenant-a", "resource-a", committed.WorkID, true)
	var response v1.GetCommitWorkResponse
	if code != http.StatusOK || protojson.Unmarshal(body, &response) != nil || response.TenantId != "tenant-a" || response.ResourceId != "resource-a" || response.WorkId != committed.WorkID || response.Revision != 1 {
		t.Fatal("work query returned unexpected record")
	}
	missing := "work-" + strings.Repeat("0", 64)
	for _, tc := range []struct {
		tenant, resource, id string
		cookie               bool
		want                 int
	}{
		{"tenant-a", "resource-a", committed.WorkID, false, http.StatusUnauthorized},
		{"tenant-b", "resource-a", committed.WorkID, true, http.StatusForbidden},
		{"tenant-a", "other", committed.WorkID, true, http.StatusForbidden},
		// Without a resource-scoped authoritative index, a missing tenant-wide
		// key cannot prove the work never existed or belongs to this resource.
		{"tenant-a", "resource-a", missing, true, http.StatusServiceUnavailable},
	} {
		if got, _ := call(tc.tenant, tc.resource, tc.id, tc.cookie); got != tc.want {
			t.Fatalf("work query status %d, want %d", got, tc.want)
		}
	}
	if after, err := f.Snapshot(ctx); err != nil || after != before {
		t.Fatal("read changed fixture state")
	}
	if err := f.CloseFixtureFence(ctx); err != nil {
		t.Fatal("fixture fence transition failed")
	}
	for _, id := range []string{committed.WorkID, missing} {
		if code, _ := call("tenant-a", "resource-a", id, true); code != http.StatusServiceUnavailable {
			t.Fatal("stale work authorization disclosed result")
		}
	}
}

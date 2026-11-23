//go:build switchyard_isolated_test

package oryauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/protobuf/encoding/protojson"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/currentintent"
)

// This test grant is synthetic and separate from commit authorization. It
// cannot establish production policy, revocation or recovery trust.
type isolatedIntentGrant struct {
	actor string
	base  controller.CommitAuthorization
}

func (g isolatedIntentGrant) AuthorizeIntentRead(_ context.Context, actor, tenant, resource string) (controller.CommitAuthorization, error) {
	if actor != g.actor || tenant != "tenant-a" || resource != "resource-a" {
		return controller.CommitAuthorization{}, controller.ErrForbidden
	}
	grant := g.base
	f := grant.Fence.Fence
	grant.Decision = domain.AuthDecisionEvidence{TenantID: tenant, ActorID: actor, ResourceID: resource, Operation: controller.IntentReadOperation, AuthorityEpoch: f.AuthorityEpoch, Generation: f.Generation, Snapshot: f.Snapshot, Verified: true, Allowed: true}
	return grant, nil
}

// Real Ory session and fresh isolated etcd; read authorization and epoch are
// deliberately fixtures. No production listener or storage is configured.
func runIsolatedCurrentIntent(t *testing.T, auth *Authenticator, actor, cookie string) {
	t.Helper()
	evaluator, snap := isolatedPolicy(t, actor)
	f, err := etcd.NewIsolated524(snap)
	if err != nil {
		t.Fatal("isolated intent fixture unavailable")
	}
	defer f.Close()
	commit, err := controller.NewCommitService(f.Store, isolatedGrant{evaluator: evaluator, base: f.Grant, expected: snap})
	if err != nil {
		t.Fatal(err)
	}
	store, ok := f.Store.(controller.CurrentIntentStore)
	if !ok {
		t.Fatal("current intent store unavailable")
	}
	query, err := controller.NewCurrentIntentService(store, isolatedIntentGrant{actor: actor, base: f.Grant})
	if err != nil {
		t.Fatal(err)
	}
	service, err := currentintent.New(auth, query)
	if err != nil {
		t.Fatal(err)
	}
	app := khttp.NewServer()
	if err := currentintent.RegisterHTTP(app, service); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(app)
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	first := []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","defaultAction":{"kind":"block"},"rules":[],"addressGroups":[]}`)
	request := controller.CommitRequest{TenantID: "tenant-a", ResourceID: "resource-a", ActorID: actor, RequestID: "current-test", IdempotencyKey: "current-first", Precondition: controller.CreateIfAbsent, Content: first}
	if result, err := commit.Submit(ctx, request); err != nil || result.Revision != 1 {
		t.Fatal("initial intent commit failed")
	}
	call := func(tenant, resource string, withCookie bool) (int, []byte) {
		t.Helper()
		params := url.Values{"tenantId": {tenant}, "resourceId": {resource}}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/v1/current-intent?"+params.Encode(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if withCookie {
			req.Header.Set("Cookie", cookie)
		}
		res, err := server.Client().Do(req)
		if err != nil {
			t.Fatal("isolated current intent request failed")
		}
		defer res.Body.Close()
		body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		if err != nil {
			t.Fatal("isolated current intent response failed")
		}
		return res.StatusCode, body
	}
	check := func(expected []byte, revision uint64) uint64 {
		t.Helper()
		code, body := call("tenant-a", "resource-a", true)
		var response v1.GetCurrentIntentResponse
		digest := sha256.Sum256(expected)
		if code != http.StatusOK || protojson.Unmarshal(body, &response) != nil || response.TenantId != "tenant-a" || response.ResourceId != "resource-a" || response.Revision != revision || response.Sha256 != hex.EncodeToString(digest[:]) || !bytes.Equal(response.IntentJson, expected) {
			t.Fatal("current intent response mismatch")
		}
		return response.Revision
	}
	baseline := check(first, 1)
	for _, tc := range []struct {
		tenant, resource string
		cookie           bool
		want             int
	}{
		{"tenant-a", "resource-a", false, http.StatusUnauthorized},
		{"tenant-b", "resource-a", true, http.StatusForbidden},
		{"tenant-a", "other", true, http.StatusForbidden},
	} {
		if code, _ := call(tc.tenant, tc.resource, tc.cookie); code != tc.want {
			t.Fatalf("current intent status %d, want %d", code, tc.want)
		}
	}
	second := append(append([]byte(nil), first...), '\n')
	request.IdempotencyKey = "current-second"
	request.Precondition = controller.UpdateRevision
	request.ExpectedRevision = baseline
	request.Content = second
	if result, err := commit.Submit(ctx, request); err != nil || result.Revision != 2 {
		t.Fatal("baseline update failed")
	}
	check(second, 2)
	request.IdempotencyKey = "current-stale"
	request.Content = first
	if _, err := commit.Submit(ctx, request); !errors.Is(err, controller.ErrRevisionConflict) {
		t.Fatal("stale baseline was accepted")
	}
	check(second, 2)
	if err := f.CloseFixtureFence(ctx); err != nil {
		t.Fatal("fixture fence transition failed")
	}
	if code, _ := call("tenant-a", "resource-a", true); code != http.StatusServiceUnavailable {
		t.Fatal("stale read authorization disclosed intent")
	}
}

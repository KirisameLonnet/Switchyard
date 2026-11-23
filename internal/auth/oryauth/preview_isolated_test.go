//go:build switchyard_isolated_test

package oryauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/controller"
	"switchyard/internal/service/preview"
)

// Real Ory session, fresh etcd and browser boundary; authorization and epoch
// are synthetic fixture assertions. Preview does not bind later submission,
// establish production revocation or recovery safety, or install anything.
func runIsolatedPreview(t *testing.T, auth *Authenticator, actor, cookie string) {
	t.Helper()
	evaluator, snapshot := isolatedPolicy(t, actor)
	fixture, err := etcd.NewIsolated524(snapshot)
	if err != nil {
		t.Fatal("isolated preview fixture unavailable")
	}
	defer fixture.Close()
	commit, err := controller.NewCommitService(fixture.Store, isolatedGrant{evaluator: evaluator, base: fixture.Grant, expected: snapshot})
	if err != nil {
		t.Fatal(err)
	}
	store, ok := fixture.Store.(controller.CurrentIntentStore)
	if !ok {
		t.Fatal("isolated intent reader unavailable")
	}
	reader, err := controller.NewCurrentIntentService(store, isolatedIntentGrant{actor: actor, base: fixture.Grant})
	if err != nil {
		t.Fatal(err)
	}
	query, err := controller.NewPreviewIntentService(reader)
	if err != nil {
		t.Fatal(err)
	}
	service, err := preview.New(auth, query)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(nil)
	origin := "https://" + server.Listener.Addr().String()
	handler, err := preview.NewHTTPHandler(origin, service)
	if err != nil {
		t.Fatal("preview browser boundary unavailable")
	}
	server.Config.Handler = handler
	server.StartTLS()
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	baseline := []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","defaultAction":{"kind":"block"},"rules":[{"id":"rule-a","order":10,"match":{},"action":{"kind":"block"}}],"addressGroups":[]}`)
	candidate := []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","defaultAction":{"kind":"block"},"rules":[{"id":"rule-a","order":10,"match":{},"action":{"kind":"route","egress":"exit-a"}}],"addressGroups":[]}`)
	commitRequest := controller.CommitRequest{TenantID: "tenant-a", ResourceID: "resource-a", ActorID: actor, RequestID: "preview-fixture", IdempotencyKey: "preview-seed", Precondition: controller.CreateIfAbsent, Content: baseline}
	if result, err := commit.Submit(ctx, commitRequest); err != nil || result.Revision != 1 {
		t.Fatal("preview baseline seed failed")
	}
	snapshotPrefix := func() [32]byte {
		t.Helper()
		value, err := fixture.Snapshot(ctx)
		if err != nil {
			t.Fatal("fixture state unavailable")
		}
		return value
	}
	call := func(tenant, resource string, revision uint64, origins, sites []string, withCookie bool) (int, []byte) {
		t.Helper()
		payload, err := json.Marshal(map[string]any{"tenantId": tenant, "resourceId": resource, "expectedRevision": strconv.FormatUint(revision, 10), "candidate": candidate})
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/v1/intent:preview", bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		for _, v := range origins {
			req.Header.Add("Origin", v)
		}
		for _, v := range sites {
			req.Header.Add("Sec-Fetch-Site", v)
		}
		if withCookie {
			req.Header.Set("Cookie", cookie)
		}
		before := snapshotPrefix()
		res, err := server.Client().Do(req)
		if err != nil {
			t.Fatal("isolated preview request failed")
		}
		defer res.Body.Close()
		body, err := io.ReadAll(io.LimitReader(res.Body, 2<<20))
		if err != nil {
			t.Fatal("isolated preview response failed")
		}
		if snapshotPrefix() != before {
			t.Fatal("preview request changed fixture authority")
		}
		return res.StatusCode, body
	}
	same := []string{origin}
	site := []string{"same-origin"}
	check := func(expected []byte, revision uint64) {
		t.Helper()
		code, body := call("tenant-a", "resource-a", revision, same, site, true)
		var response v1.PreviewIntentResponse
		baselineHash, candidateHash := sha256.Sum256(expected), sha256.Sum256(candidate)
		if code != http.StatusOK || protojson.Unmarshal(body, &response) != nil || response.TenantId != "tenant-a" || response.ResourceId != "resource-a" || response.BaselineRevision != revision || response.BaselineDigest != hex.EncodeToString(baselineHash[:]) || response.CandidateDigest != hex.EncodeToString(candidateHash[:]) {
			t.Fatalf("preview response mismatch: status %d", code)
		}
		diff := response.Difference
		if diff == nil || len(diff.Rules) != 1 || diff.Rules[0].RuleId != "rule-a" || diff.Rules[0].Kind != "changed" || !slices.Equal(diff.Rules[0].Fields, []string{"action.kind", "action.egress"}) || diff.Rules[0].Before == nil || diff.Rules[0].After == nil || diff.Rules[0].Before.Action == nil || diff.Rules[0].After.Action == nil || diff.Rules[0].Before.Action.Kind != "block" || diff.Rules[0].After.Action.Kind != "route" || diff.Rules[0].After.Action.Egress != "exit-a" {
			t.Fatal("preview structural difference missing")
		}
	}
	check(baseline, 1)
	for _, tc := range []struct {
		name, tenant, resource string
		origins, sites         []string
		cookie                 bool
		want                   int
	}{
		{"no session", "tenant-a", "resource-a", same, site, false, http.StatusUnauthorized},
		{"cross tenant", "tenant-b", "resource-a", same, site, true, http.StatusForbidden},
		{"cross resource", "tenant-a", "other", same, site, true, http.StatusForbidden},
		{"missing origin", "tenant-a", "resource-a", nil, site, true, http.StatusForbidden},
		{"cross site", "tenant-a", "resource-a", same, []string{"cross-site"}, true, http.StatusForbidden},
		{"duplicate origin", "tenant-a", "resource-a", []string{origin, origin}, site, true, http.StatusForbidden},
		{"missing fetch site", "tenant-a", "resource-a", same, nil, true, http.StatusForbidden},
		{"duplicate fetch site", "tenant-a", "resource-a", same, []string{"same-origin", "same-origin"}, true, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if code, _ := call(tc.tenant, tc.resource, 1, tc.origins, tc.sites, tc.cookie); code != tc.want {
				t.Fatalf("preview rejection status %d", code)
			}
		})
	}
	second := append(append([]byte(nil), baseline...), '\n')
	commitRequest.IdempotencyKey = "preview-update"
	commitRequest.Precondition = controller.UpdateRevision
	commitRequest.ExpectedRevision = 1
	commitRequest.Content = second
	if result, err := commit.Submit(ctx, commitRequest); err != nil || result.Revision != 2 {
		t.Fatal("preview fixture baseline update failed")
	}
	if code, _ := call("tenant-a", "resource-a", 1, same, site, true); code != http.StatusConflict {
		t.Fatalf("stale baseline status %d", code)
	}
	check(second, 2)
	if err := fixture.CloseFixtureFence(ctx); err != nil {
		t.Fatal("preview fixture fence transition failed")
	}
	if code, _ := call("tenant-a", "resource-a", 2, same, site, true); code != http.StatusServiceUnavailable {
		t.Fatalf("closed fence status %d", code)
	}
}

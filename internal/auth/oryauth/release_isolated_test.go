package oryauth

// This file only joins the isolated Kratos login test to the real ReleaseService
// transport and controller with synthetic authorization data and real OPA. Storage
// is either an in-memory fake or, with an opt-in test tag, a fresh isolated
// etcd. Neither mode constructs a product service or recovery trust root.
import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/protobuf/encoding/protojson"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/browserwrite"
	"switchyard/internal/service/release"
)

type isolatedGrant struct {
	evaluator *commitpolicy.Evaluator
	base      controller.CommitAuthorization
	expected  domain.AuthSnapshot
}

func isolatedPolicy(t *testing.T, actor string) (*commitpolicy.Evaluator, domain.AuthSnapshot) {
	t.Helper()
	snapshot := commitpolicy.Snapshot{Schema: commitpolicy.SnapshotSchema, Tenant: "tenant-a", Version: "fixture", Complete: true, Grants: []commitpolicy.Grant{{Actor: actor, Resource: "resource-a", Operation: commitpolicy.OperationCommitIntent}}}
	digest, err := commitpolicy.SnapshotDigest(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	evaluator, err := commitpolicy.New(context.Background(), snapshot, digest)
	if err != nil {
		t.Fatal(err)
	}
	return evaluator, domain.AuthSnapshot{PGRevision: 1, StateDigest: digest, PolicyVersion: snapshot.Version, PolicyDigest: commitpolicy.PolicyDigest()}
}

func (g isolatedGrant) AuthorizeCommit(ctx context.Context, actor, tenant, resource string) (controller.CommitAuthorization, error) {
	// This fixture has exactly one known tenant; it is not a tenant directory.
	if tenant != "tenant-a" {
		return controller.CommitAuthorization{}, controller.ErrForbidden
	}
	grant := g.base
	f := grant.Fence.Fence
	if f.Snapshot != g.expected {
		return controller.CommitAuthorization{}, controller.ErrAuthorizationUnknown
	}
	switch g.evaluator.Evaluate(ctx, commitpolicy.Request{Tenant: tenant, Actor: actor, Resource: resource, Operation: controller.CommitIntentOperation, SnapshotVersion: f.Snapshot.PolicyVersion, SnapshotDigest: f.Snapshot.StateDigest, PolicyDigest: f.Snapshot.PolicyDigest}) {
	case commitpolicy.Deny:
		return controller.CommitAuthorization{}, controller.ErrForbidden
	case commitpolicy.Allow:
	default:
		return controller.CommitAuthorization{}, controller.ErrAuthorizationUnknown
	}
	// Verified is solely an assertion by this isolated fixture; OPA does not
	// establish snapshot provenance, epoch independence, or production trust.
	grant.Decision = domain.AuthDecisionEvidence{TenantID: tenant, ActorID: actor, ResourceID: resource, Operation: controller.CommitIntentOperation, AuthorityEpoch: f.AuthorityEpoch, Generation: f.Generation, Snapshot: f.Snapshot, Verified: true, Allowed: true}
	return grant, nil
}

func TestIsolatedGrantBindsPolicyAndSnapshot(t *testing.T) {
	evaluator, snap := isolatedPolicy(t, "actor-a")
	base := controller.CommitAuthorization{Fence: domain.ObservedAuthFence{Fence: domain.AuthFence{TenantID: "tenant-a", AuthorityEpoch: "fixture-epoch", Generation: 1, Phase: domain.AuthFenceActive, Snapshot: snap}, Revision: 1}, Epoch: domain.TrustedAuthEpoch{TenantID: "tenant-a", Epoch: "fixture-epoch", Revision: 1}}
	grant := isolatedGrant{evaluator: evaluator, base: base, expected: snap}
	if _, err := grant.AuthorizeCommit(context.Background(), "actor-a", "tenant-a", "resource-a"); err != nil {
		t.Fatalf("exact fixture grant: %v", err)
	}
	for _, scope := range [][3]string{{"other", "tenant-a", "resource-a"}, {"actor-a", "tenant-b", "resource-a"}, {"actor-a", "tenant-a", "other"}} {
		if _, err := grant.AuthorizeCommit(context.Background(), scope[0], scope[1], scope[2]); err != controller.ErrForbidden {
			t.Fatalf("unexpected denial for %v: %v", scope, err)
		}
	}
	mutations := []func(*domain.AuthSnapshot){
		func(s *domain.AuthSnapshot) { s.PGRevision++ },
		func(s *domain.AuthSnapshot) { s.StateDigest = strings.Repeat("a", 64) },
		func(s *domain.AuthSnapshot) { s.PolicyVersion = "other" },
		func(s *domain.AuthSnapshot) { s.PolicyDigest = strings.Repeat("b", 64) },
	}
	for _, mutate := range mutations {
		changed := grant
		mutate(&changed.base.Fence.Fence.Snapshot)
		if _, err := changed.AuthorizeCommit(context.Background(), "actor-a", "tenant-a", "resource-a"); err != controller.ErrAuthorizationUnknown {
			t.Fatalf("changed snapshot accepted: %v", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := grant.AuthorizeCommit(ctx, "actor-a", "tenant-a", "resource-a"); err != controller.ErrAuthorizationUnknown {
		t.Fatalf("cancelled authorization accepted: %v", err)
	}
}

type isolatedEntry struct {
	digest [32]byte
	result controller.CommitResult
}
type isolatedStore struct {
	mu      sync.Mutex
	entries map[string]isolatedEntry
	current uint64
	unknown bool
}

func (s *isolatedStore) LookupReplay(_ context.Context, r controller.AtomicCommit) (controller.CommitResult, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.unknown {
		return controller.CommitResult{}, false, controller.ErrOutcomeUnknown
	}
	x, ok := s.entries[r.IdempotencyKey]
	if !ok {
		return controller.CommitResult{}, false, nil
	}
	if x.digest != r.Digest {
		return controller.CommitResult{}, false, controller.ErrIdempotencyConflict
	}
	return x.result, true, nil
}
func (s *isolatedStore) CommitIntent(_ context.Context, r controller.AtomicCommit) (controller.CommitResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.unknown {
		return controller.CommitResult{}, controller.ErrOutcomeUnknown
	}
	if x, ok := s.entries[r.IdempotencyKey]; ok {
		if x.digest != r.Digest {
			return controller.CommitResult{}, controller.ErrIdempotencyConflict
		}
		return x.result, nil
	}
	if (r.Precondition == controller.CreateIfAbsent && s.current != 0) || (r.Precondition == controller.UpdateRevision && r.ExpectedRevision != s.current) {
		return controller.CommitResult{}, controller.ErrRevisionConflict
	}
	s.current++
	result := controller.CommitResult{Revision: s.current, WorkID: fmt.Sprintf("fixture-work-%d", s.current)}
	s.entries[r.IdempotencyKey] = isolatedEntry{r.Digest, result}
	return result, nil
}

// isolatedRelease performs real TLS HTTP and Kratos whoami calls only inside
// the already verified isolated network namespace using the in-memory store.
// The restricted browser guard is explicitly installed for this test only;
// the synthetic grant is not product authorization.
func isolatedRelease(t *testing.T, auth *Authenticator, actor, cookie string) func() {
	t.Helper()
	store := &isolatedStore{entries: make(map[string]isolatedEntry)}
	evaluator, snap := isolatedPolicy(t, actor)
	base := controller.CommitAuthorization{Fence: domain.ObservedAuthFence{Fence: domain.AuthFence{TenantID: "tenant-a", AuthorityEpoch: "fixture-epoch", Generation: 1, Phase: domain.AuthFenceActive, Snapshot: snap}, Revision: 1}, Epoch: domain.TrustedAuthEpoch{TenantID: "tenant-a", Epoch: "fixture-epoch", Revision: 1}}
	return isolatedReleaseUsing(t, auth, actor, cookie, store, isolatedGrant{evaluator: evaluator, base: base, expected: snap}, func(v bool) { store.mu.Lock(); store.unknown = v; store.mu.Unlock() }, func() uint64 { store.mu.Lock(); defer store.mu.Unlock(); return store.current }, func() [32]byte {
		store.mu.Lock()
		defer store.mu.Unlock()
		return sha256.Sum256([]byte(fmt.Sprintf("%d:%d", store.current, len(store.entries))))
	}, func() func(string, string, []byte) { return func(string, string, []byte) {} })
}

func isolatedReleaseUsing(t *testing.T, auth *Authenticator, actor, cookie string, store controller.CommitStore, grant controller.Authorizer, setUnknown func(bool), countWrites func() uint64, snapshot func() [32]byte, beforeConcurrent func() func(string, string, []byte)) func() {
	t.Helper()
	commit, err := controller.NewCommitService(store, grant)
	if err != nil {
		t.Fatal(err)
	}
	service, err := release.New(auth, commit)
	if err != nil {
		t.Fatal(err)
	}
	app := khttp.NewServer()
	if err = release.RegisterHTTP(app, service); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(nil)
	origin := "https://" + server.Listener.Addr().String()
	guard, err := browserwrite.NewRestricted(origin, app)
	if err != nil {
		t.Fatal("restricted browser boundary unavailable")
	}
	server.Config.Handler = guard
	server.StartTLS()
	t.Cleanup(server.Close)
	body := `{"tenantId":"tenant-a","resourceId":"resource-a","requestId":"test","idempotencyKey":"key","createIfAbsent":true,"intentJson":"eyJzY2hlbWFWZXJzaW9uIjoic3dpdGNoeWFyZC5pbnRlbnQudjEiLCJ0ZW5hbnRJZCI6InRlbmFudC1hIiwiZGVmYXVsdEFjdGlvbiI6eyJraW5kIjoiYmxvY2sifSwicnVsZXMiOltdLCJhZGRyZXNzR3JvdXBzIjpbXX0="}`
	callWithSites := func(payload string, headers, sites []string, useCookie bool) (int, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, server.URL+"/v1/intent:submit", bytes.NewBufferString(payload))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		for _, v := range headers {
			req.Header.Add("Origin", v)
		}
		for _, v := range sites {
			req.Header.Add("Sec-Fetch-Site", v)
		}
		if useCookie {
			req.Header.Set("Cookie", cookie)
		}
		res, err := server.Client().Do(req)
		if err != nil {
			t.Fatal("isolated release request failed")
		}
		defer res.Body.Close()
		out, err := io.ReadAll(io.LimitReader(res.Body, 16<<10))
		if err != nil {
			t.Fatal("isolated release response failed")
		}
		return res.StatusCode, string(out)
	}
	call := func(payload string, headers []string, useCookie bool) (int, string) {
		return callWithSites(payload, headers, []string{"same-origin"}, useCookie)
	}
	for _, tc := range []struct{ origins, sites []string }{
		{nil, []string{"same-origin"}},
		{[]string{"https://attacker.invalid"}, []string{"cross-site"}},
		{[]string{origin, origin}, []string{"same-origin"}},
		{[]string{origin}, nil},
		{[]string{origin}, []string{"same-origin", "same-origin"}},
		{[]string{origin}, []string{"cross-site"}},
	} {
		before := snapshot()
		code, _ := callWithSites(body, tc.origins, tc.sites, true)
		if code != http.StatusForbidden {
			t.Fatalf("browser boundary accepted invalid headers: %d", code)
		}
		if snapshot() != before {
			t.Fatal("browser boundary rejection changed fixture prefix")
		}
	}
	if code, _ := call(body, []string{origin}, false); code != http.StatusUnauthorized {
		t.Fatalf("missing session accepted: %d", code)
	}
	cross := strings.Replace(body, `"tenantId":"tenant-a"`, `"tenantId":"tenant-b"`, 1)
	beforeDenied := snapshot()
	if code, _ := call(cross, []string{origin}, true); code != http.StatusForbidden {
		t.Fatalf("cross tenant accepted: %d", code)
	}
	if snapshot() != beforeDenied {
		t.Fatal("cross-tenant denial changed authority")
	}
	code, first := call(body, []string{origin}, true)
	if code != http.StatusOK {
		t.Fatalf("first submit status %d", code)
	}
	beforeReplay := snapshot()
	code, again := call(body, []string{origin}, true)
	if code != http.StatusOK || first != again {
		t.Fatalf("replay status %d", code)
	}
	if snapshot() != beforeReplay {
		t.Fatal("exact replay changed fixture prefix")
	}
	conflict := strings.Replace(body, `"resourceId":"resource-a"`, `"resourceId":"resource-b"`, 1)
	beforeDenied = snapshot()
	if code, _ := call(conflict, []string{origin}, true); code != http.StatusForbidden {
		t.Fatalf("cross resource accepted: %d", code)
	}
	if snapshot() != beforeDenied {
		t.Fatal("cross-resource denial changed authority")
	}
	conflict = strings.Replace(body, `"createIfAbsent":true`, `"expectedRevision":"1"`, 1)
	beforeDenied = snapshot()
	if code, _ := call(conflict, []string{origin}, true); code != http.StatusConflict {
		t.Fatalf("idempotency conflict status %d", code)
	}
	if snapshot() != beforeDenied {
		t.Fatal("idempotency conflict changed fixture prefix")
	}
	other := strings.Replace(body, `"idempotencyKey":"key"`, `"idempotencyKey":"other"`, 1)
	beforeDenied = snapshot()
	if code, _ := call(other, []string{origin}, true); code != http.StatusConflict {
		t.Fatalf("revision conflict status %d", code)
	}
	if snapshot() != beforeDenied {
		t.Fatal("revision conflict changed fixture prefix")
	}
	// The injected error is returned from LookupReplay before CommitIntent;
	// this test does not simulate a lost response after an actual transaction.
	beforeDenied = snapshot()
	setUnknown(true)
	if code, _ := call(other, []string{origin}, true); code != http.StatusServiceUnavailable {
		t.Fatalf("unknown status %d", code)
	}
	setUnknown(false)
	if snapshot() != beforeDenied {
		t.Fatal("injected lookup failure changed fixture prefix")
	}
	count := countWrites()
	if count != 1 {
		t.Fatal("unexpected fixture writes")
	}
	verifyConcurrent := beforeConcurrent()
	update := strings.Replace(body, `"createIfAbsent":true`, `"expectedRevision":"1"`, 1)
	type result struct {
		code    int
		body    string
		key     string
		payload string
	}
	results := make(chan result, 2)
	start := make(chan struct{})
	for _, key := range []string{"concurrent-a", "concurrent-b"} {
		payload := strings.Replace(update, `"idempotencyKey":"key"`, `"idempotencyKey":"`+key+`"`, 1)
		go func() {
			got := result{key: key, payload: payload}
			defer func() { results <- got }()
			<-start
			got.code, got.body = call(payload, []string{origin}, true)
		}()
	}
	close(start)
	committed, conflicts := 0, 0
	winnerKey, winnerWork := "", ""
	var winnerContent []byte
	for range 2 {
		got := <-results
		switch {
		case got.code == http.StatusOK:
			committed++
			var response v1.SubmitIntentResponse
			if protojson.Unmarshal([]byte(got.body), &response) != nil || response.Revision != 2 || response.WorkId == "" {
				t.Fatal("invalid winning response")
			}
			winnerKey, winnerWork = got.key, response.WorkId
			var request v1.SubmitIntentRequest
			if protojson.Unmarshal([]byte(got.payload), &request) != nil || request.TenantId != "tenant-a" || request.ResourceId != "resource-a" || request.IdempotencyKey != got.key || request.GetExpectedRevision() != 1 || len(request.IntentJson) == 0 {
				t.Fatal("invalid winning request fixture")
			}
			winnerContent = append([]byte(nil), request.IntentJson...)
		case got.code == http.StatusConflict && strings.Contains(got.body, "REVISION_CONFLICT"):
			conflicts++
		default:
			t.Fatalf("unexpected concurrent submission status %d", got.code)
		}
	}
	if committed != 1 || conflicts != 1 || countWrites() != 2 {
		t.Fatal("concurrent requests did not produce exactly one update")
	}
	verifyConcurrent(winnerKey, winnerWork, winnerContent)
	return func() {
		beforeDenied := snapshot()
		assertAuthFailure := func(payload string) {
			code, response := call(payload, []string{origin}, true)
			if !(code == http.StatusUnauthorized && strings.Contains(response, "UNAUTHENTICATED")) && !(code == http.StatusServiceUnavailable && strings.Contains(response, "AUTHENTICATION_UNAVAILABLE")) {
				t.Fatalf("old session did not fail at authentication: %d", code)
			}
		}
		assertAuthFailure(body)
		update := strings.Replace(body, `"createIfAbsent":true`, `"expectedRevision":"2"`, 1)
		update = strings.Replace(update, `"idempotencyKey":"key"`, `"idempotencyKey":"after-logout"`, 1)
		assertAuthFailure(update)
		if countWrites() != 2 {
			t.Fatal("revoked session changed fixture authority")
		}
		if snapshot() != beforeDenied {
			t.Fatal("revoked session changed authority")
		}
	}
}

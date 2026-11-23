package controller

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"

	"switchyard/internal/domain"
)

// memoryAuthority is a contract-test double, not an etcd implementation.
type memoryAuthority struct {
	mu                  sync.Mutex
	resources           map[string]storedIntent
	keys                map[string]storedCommit
	writes, work, audit int
	loseResponse        bool
	fenceRevision       uint64
	epochRevision       uint64
	epochID             string
	phase               domain.AuthFencePhase
}

type storedIntent struct {
	revision uint64
	content  []byte
}

type storedCommit struct {
	digest [32]byte
	result CommitResult
}

func newMemoryAuthority() *memoryAuthority {
	return &memoryAuthority{resources: make(map[string]storedIntent), keys: make(map[string]storedCommit), fenceRevision: 20, epochRevision: 30, epochID: "epoch-1", phase: domain.AuthFenceActive}
}

func (s *memoryAuthority) CommitIntent(_ context.Context, req AtomicCommit) (CommitResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fence := req.AuthorizationFence
	if fence.TenantID != req.TenantID || fence.FenceRevision != s.fenceRevision || fence.EpochRevision != s.epochRevision || fence.AuthorityEpoch != s.epochID || s.phase != domain.AuthFenceActive {
		return CommitResult{}, ErrAuthorizationChanged
	}
	// The double uses length-prefixed composite keys to avoid key aliasing.
	key := fmt.Sprintf("%d:%s%d:%s", len(req.TenantID), req.TenantID, len(req.IdempotencyKey), req.IdempotencyKey)
	resource := fmt.Sprintf("%d:%s%d:%s", len(req.TenantID), req.TenantID, len(req.ResourceID), req.ResourceID)
	if old, ok := s.keys[key]; ok {
		if old.digest != req.Digest {
			return CommitResult{}, ErrIdempotencyConflict
		}
		return old.result, nil
	}
	current, exists := s.resources[resource]
	if (req.Precondition == CreateIfAbsent && exists) || (req.Precondition == UpdateRevision && (!exists || current.revision != req.ExpectedRevision)) {
		return CommitResult{}, ErrRevisionConflict
	}
	result := CommitResult{Revision: current.revision + 1, WorkID: fmt.Sprintf("work-%d", s.writes+1)}
	s.resources[resource] = storedIntent{revision: result.Revision, content: append([]byte(nil), req.Content...)}
	s.keys[key] = storedCommit{digest: req.Digest, result: result}
	s.writes++
	s.work++
	s.audit++
	if s.loseResponse {
		s.loseResponse = false
		return CommitResult{}, errors.New("response lost after commit")
	}
	return result, nil
}

type authorizerFunc func(context.Context, string, string, string) (CommitAuthorization, error)

func (f authorizerFunc) AuthorizeCommit(ctx context.Context, actor, tenant, resource string) (CommitAuthorization, error) {
	return f(ctx, actor, tenant, resource)
}

type storeFunc func(context.Context, AtomicCommit) (CommitResult, error)

func (f storeFunc) CommitIntent(ctx context.Context, req AtomicCommit) (CommitResult, error) {
	return f(ctx, req)
}

func allow() Authorizer {
	return authorizerFunc(func(_ context.Context, actor, tenant, resource string) (CommitAuthorization, error) {
		return testGrant(actor, tenant, resource, 20, 30, "epoch-1", domain.AuthFenceActive), nil
	})
}

func testGrant(actor, tenant, resource string, fenceRevision, epochRevision uint64, epochID string, phase domain.AuthFencePhase) CommitAuthorization {
	fence, epoch, _, _ := fenceFixture()
	fence.Revision, fence.Fence.TenantID, fence.Fence.AuthorityEpoch, fence.Fence.Phase = fenceRevision, tenant, epochID, phase
	epoch.TenantID, epoch.Epoch, epoch.Revision = tenant, epochID, epochRevision
	decision := decisionFor(fence.Fence)
	decision.ActorID, decision.ResourceID, decision.Operation = actor, resource, CommitIntentOperation
	return CommitAuthorization{Fence: fence, Epoch: epoch, Decision: decision}
}

func request(key string) CommitRequest {
	return CommitRequest{TenantID: "tenant-a", ResourceID: "policy", ActorID: "alice", RequestID: "request", IdempotencyKey: key, Precondition: CreateIfAbsent, Content: []byte("intent")}
}

func service(t *testing.T, store CommitStore, auth Authorizer) *CommitService {
	t.Helper()
	s, err := NewCommitService(store, auth)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestConcurrentRevisionCASAndIdempotency(t *testing.T) {
	store := newMemoryAuthority()
	s := service(t, store, allow())
	initial, err := s.Submit(context.Background(), request("create"))
	if err != nil || initial.Revision != 1 {
		t.Fatalf("create: %#v, %v", initial, err)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, key := range []string{"edit-a", "edit-b"} {
		wg.Add(1)
		go func(key string) {
			defer wg.Done()
			r := request(key)
			r.Precondition, r.ExpectedRevision, r.Content = UpdateRevision, 1, []byte(key)
			_, err := s.Submit(context.Background(), r)
			results <- err
		}(key)
	}
	wg.Wait()
	close(results)
	success, conflicts := 0, 0
	for err := range results {
		if err == nil {
			success++
		} else if errors.Is(err, ErrRevisionConflict) {
			conflicts++
		} else {
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if success != 1 || conflicts != 1 || store.writes != 2 || store.work != 2 || store.audit != 2 {
		t.Fatalf("success=%d conflict=%d authority=%#v", success, conflicts, store)
	}
}

func TestConcurrentSameKeyReturnsOriginalResult(t *testing.T) {
	store := newMemoryAuthority()
	s := service(t, store, allow())
	const calls = 30
	results := make(chan CommitResult, calls)
	errs := make(chan error, calls)
	var wg sync.WaitGroup
	for i := 0; i < calls; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := s.Submit(context.Background(), request("same"))
			results <- got
			errs <- err
		}()
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("retry: %v", err)
		}
	}
	var first CommitResult
	for got := range results {
		if first.Revision == 0 {
			first = got
		} else if got != first {
			t.Fatalf("results differ: %#v vs %#v", got, first)
		}
	}
	if first.Revision != 1 || store.writes != 1 || store.work != 1 || store.audit != 1 {
		t.Fatalf("unexpected authority state: %#v %#v", first, store)
	}
}

func TestIdempotencyScopeAndDigest(t *testing.T) {
	store := newMemoryAuthority()
	s := service(t, store, allow())
	base := request("key")
	want, err := s.Submit(context.Background(), base)
	if err != nil {
		t.Fatal(err)
	}
	retry := base
	retry.RequestID = "new-transport-request"
	got, err := s.Submit(context.Background(), retry)
	if err != nil || got != want {
		t.Fatalf("same request retry: %#v, %v", got, err)
	}
	for name, change := range map[string]func(*CommitRequest){
		"content":      func(r *CommitRequest) { r.Content = []byte("changed") },
		"resource":     func(r *CommitRequest) { r.ResourceID = "different" },
		"actor":        func(r *CommitRequest) { r.ActorID = "bob" },
		"precondition": func(r *CommitRequest) { r.Precondition, r.ExpectedRevision = UpdateRevision, 1 },
	} {
		t.Run(name, func(t *testing.T) {
			r := base
			change(&r)
			if got, err := s.Submit(context.Background(), r); !errors.Is(err, ErrIdempotencyConflict) || got != (CommitResult{}) {
				t.Fatalf("got %#v, %v", got, err)
			}
		})
	}
	otherTenant := base
	otherTenant.TenantID = "tenant-b"
	if got, err := s.Submit(context.Background(), otherTenant); err != nil || got.Revision != 1 || got.WorkID == want.WorkID {
		t.Fatalf("tenant scoping: %#v, %v", got, err)
	}
	if store.writes != 2 || store.work != 2 || store.audit != 2 {
		t.Fatalf("unexpected writes: %#v", store)
	}
}

func TestResponseLossAndAuthorizationOnRetry(t *testing.T) {
	store := newMemoryAuthority()
	store.loseResponse = true
	allowed := true
	auth := authorizerFunc(func(_ context.Context, actor, tenant, resource string) (CommitAuthorization, error) {
		if !allowed {
			return CommitAuthorization{}, ErrForbidden
		}
		return testGrant(actor, tenant, resource, 20, 30, "epoch-1", domain.AuthFenceActive), nil
	})
	s := service(t, store, auth)
	input := request("key")
	if got, err := s.Submit(context.Background(), input); !errors.Is(err, ErrOutcomeUnknown) || got != (CommitResult{}) {
		t.Fatalf("lost response: %#v %v", got, err)
	}
	allowed = false
	if got, err := s.Submit(context.Background(), input); !errors.Is(err, ErrForbidden) || got != (CommitResult{}) {
		t.Fatalf("unauthorized retry: %#v %v", got, err)
	}
	allowed = true
	got, err := s.Submit(context.Background(), input)
	if err != nil || got.Revision != 1 || got.WorkID == "" || store.writes != 1 || store.work != 1 || store.audit != 1 {
		t.Fatalf("retry after lost response: %#v %v", got, err)
	}
}

func TestInvalidAndUnauthorizedRequestsDoNotWrite(t *testing.T) {
	store := newMemoryAuthority()
	s := service(t, store, allow())
	for name, change := range map[string]func(*CommitRequest){
		"tenant":                  func(r *CommitRequest) { r.TenantID = " " },
		"resource":                func(r *CommitRequest) { r.ResourceID = "" },
		"actor":                   func(r *CommitRequest) { r.ActorID = "" },
		"request":                 func(r *CommitRequest) { r.RequestID = "" },
		"key":                     func(r *CommitRequest) { r.IdempotencyKey = "" },
		"content":                 func(r *CommitRequest) { r.Content = nil },
		"unknown precondition":    func(r *CommitRequest) { r.Precondition = "other" },
		"create revision":         func(r *CommitRequest) { r.ExpectedRevision = 1 },
		"update without revision": func(r *CommitRequest) { r.Precondition = UpdateRevision },
	} {
		t.Run(name, func(t *testing.T) {
			r := request("key")
			change(&r)
			if got, err := s.Submit(context.Background(), r); !errors.Is(err, ErrInvalidRequest) || got != (CommitResult{}) {
				t.Fatalf("got %#v %v", got, err)
			}
		})
	}
	denied := service(t, store, authorizerFunc(func(context.Context, string, string, string) (CommitAuthorization, error) {
		return CommitAuthorization{}, ErrForbidden
	}))
	if _, err := denied.Submit(context.Background(), request("key")); !errors.Is(err, ErrForbidden) {
		t.Fatalf("denial: %v", err)
	}
	unknown := service(t, store, authorizerFunc(func(context.Context, string, string, string) (CommitAuthorization, error) {
		return CommitAuthorization{}, errors.New("not reachable")
	}))
	if _, err := unknown.Submit(context.Background(), request("key")); !errors.Is(err, ErrAuthorizationUnknown) {
		t.Fatalf("unknown auth: %v", err)
	}
	if store.writes != 0 || store.work != 0 || store.audit != 0 {
		t.Fatalf("unexpected writes: %#v", store)
	}
}

func TestAuthorizationDenialRequiresDefinitiveOutcome(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want error
	}{
		{"known denial", ErrForbidden, ErrForbidden},
		{"wrapped denial", fmt.Errorf("authorization decision: %w", ErrForbidden), ErrForbidden},
		{"denial and unknown", errors.Join(ErrForbidden, ErrAuthorizationUnknown), ErrAuthorizationUnknown},
		{"denial and backend failure", errors.Join(ErrForbidden, errors.New("backend failure")), ErrAuthorizationUnknown},
		{"nested denial and backend failure", fmt.Errorf("wrapped: %w", errors.Join(ErrForbidden, errors.New("backend failure"))), ErrAuthorizationUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			store := storeFunc(func(context.Context, AtomicCommit) (CommitResult, error) {
				calls++
				return CommitResult{Revision: 1, WorkID: "should-not-exist"}, nil
			})
			auth := authorizerFunc(func(context.Context, string, string, string) (CommitAuthorization, error) {
				return CommitAuthorization{}, tt.err
			})
			got, err := service(t, store, auth).Submit(context.Background(), request("key"))
			if !errors.Is(err, tt.want) || got != (CommitResult{}) || calls != 0 {
				t.Fatalf("got %#v, %v, store calls %d; want %v", got, err, calls, tt.want)
			}
		})
	}
}

func TestCreateConflictAndCopiedContent(t *testing.T) {
	store := newMemoryAuthority()
	s := service(t, store, allow())
	r := request("create")
	if _, err := s.Submit(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	r.Content[0] = 'X'
	for _, item := range store.resources {
		if !reflect.DeepEqual(item.content, []byte("intent")) {
			t.Fatalf("content aliases caller: %s", item.content)
		}
	}
	if _, err := s.Submit(context.Background(), request("another")); !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("existing create: %v", err)
	}
	if store.writes != 1 || store.work != 1 || store.audit != 1 {
		t.Fatalf("unexpected writes: %#v", store)
	}
}

func TestRevokedAuthorizationCannotCommitAfterCheck(t *testing.T) {
	store := newMemoryAuthority()
	started, resume := make(chan struct{}), make(chan struct{})
	revoked := false // protected by store.mu, as is the fake authorization state
	auth := authorizerFunc(func(_ context.Context, actor, tenant, resource string) (CommitAuthorization, error) {
		store.mu.Lock()
		defer store.mu.Unlock()
		if revoked {
			return CommitAuthorization{}, ErrForbidden
		}
		return testGrant(actor, tenant, resource, store.fenceRevision, store.epochRevision, store.epochID, store.phase), nil
	})
	guarded := storeFunc(func(ctx context.Context, req AtomicCommit) (CommitResult, error) {
		close(started)
		<-resume
		return store.CommitIntent(ctx, req)
	})
	s := service(t, guarded, auth)
	done := make(chan error, 1)
	go func() { _, err := s.Submit(context.Background(), request("key")); done <- err }()
	<-started
	store.mu.Lock()
	store.fenceRevision++
	store.phase = domain.AuthFenceTransition
	revoked = true
	store.mu.Unlock()
	close(resume)
	if err := <-done; !errors.Is(err, ErrForbidden) {
		t.Fatalf("revocation was not reauthorized: %v", err)
	}
	if store.writes != 0 || store.work != 0 || store.audit != 0 {
		t.Fatalf("stale authorization wrote to authority: %#v", store)
	}
}

func TestRevokedAuthorizationCannotReadPriorResultAfterCheck(t *testing.T) {
	store := newMemoryAuthority()
	input := request("key")
	if _, err := service(t, store, allow()).Submit(context.Background(), input); err != nil {
		t.Fatal(err)
	}
	started, resume := make(chan struct{}), make(chan struct{})
	revoked := false // protected by store.mu
	auth := authorizerFunc(func(_ context.Context, actor, tenant, resource string) (CommitAuthorization, error) {
		store.mu.Lock()
		defer store.mu.Unlock()
		if revoked {
			return CommitAuthorization{}, ErrForbidden
		}
		return testGrant(actor, tenant, resource, store.fenceRevision, store.epochRevision, store.epochID, store.phase), nil
	})
	guarded := storeFunc(func(ctx context.Context, req AtomicCommit) (CommitResult, error) {
		close(started)
		<-resume
		return store.CommitIntent(ctx, req)
	})
	type response struct {
		result CommitResult
		err    error
	}
	done := make(chan response, 1)
	s := service(t, guarded, auth)
	go func() {
		result, err := s.Submit(context.Background(), input)
		done <- response{result, err}
	}()
	<-started
	store.mu.Lock()
	store.fenceRevision++
	store.phase = domain.AuthFenceTransition
	revoked = true
	store.mu.Unlock()
	close(resume)
	got := <-done
	if !errors.Is(got.err, ErrForbidden) || got.result != (CommitResult{}) || store.writes != 1 {
		t.Fatalf("revoked retry exposed prior result: %#v", got)
	}
}

func TestChangedAuthorizationRecheckedAndRetryBounded(t *testing.T) {
	store := newMemoryAuthority()
	calls := 0
	auth := authorizerFunc(func(_ context.Context, actor, tenant, resource string) (CommitAuthorization, error) {
		store.mu.Lock()
		defer store.mu.Unlock()
		return testGrant(actor, tenant, resource, store.fenceRevision, store.epochRevision, store.epochID, store.phase), nil
	})
	changing := storeFunc(func(ctx context.Context, req AtomicCommit) (CommitResult, error) {
		calls++
		if calls == 1 {
			store.mu.Lock()
			store.fenceRevision++
			store.mu.Unlock()
		}
		return store.CommitIntent(ctx, req)
	})
	got, err := service(t, changing, auth).Submit(context.Background(), request("key"))
	if err != nil || got.Revision != 1 || calls != 2 || store.writes != 1 {
		t.Fatalf("changed valid authorization: %#v, %v, calls %d", got, err, calls)
	}
	calls = 0
	alwaysChanged := storeFunc(func(context.Context, AtomicCommit) (CommitResult, error) {
		calls++
		return CommitResult{}, ErrAuthorizationChanged
	})
	_, err = service(t, alwaysChanged, auth).Submit(context.Background(), request("other"))
	if !errors.Is(err, ErrAuthorizationChanged) || calls != 2 {
		t.Fatalf("authorization contention should be bounded: %v, calls %d", err, calls)
	}
}

func TestUnknownOutcomeOverridesConflictAndBadRevision(t *testing.T) {
	for _, conflict := range []error{ErrRevisionConflict, ErrIdempotencyConflict, ErrAuthorizationChanged} {
		calls := 0
		unknown := storeFunc(func(context.Context, AtomicCommit) (CommitResult, error) {
			calls++
			return CommitResult{}, errors.Join(ErrOutcomeUnknown, conflict)
		})
		got, err := service(t, unknown, allow()).Submit(context.Background(), request("key"))
		if !errors.Is(err, ErrOutcomeUnknown) || got != (CommitResult{}) || calls != 1 {
			t.Fatalf("joined unknown must not be classified as conflict or retried: %#v, %v, calls %d", got, err, calls)
		}
	}
	for _, revision := range []uint64{0, 4, 5} {
		bad := storeFunc(func(context.Context, AtomicCommit) (CommitResult, error) {
			return CommitResult{Revision: revision, WorkID: "work"}, nil
		})
		r := request("key")
		r.Precondition, r.ExpectedRevision = UpdateRevision, 5
		if got, err := service(t, bad, allow()).Submit(context.Background(), r); !errors.Is(err, ErrOutcomeUnknown) || got != (CommitResult{}) {
			t.Fatalf("non-advancing revision %d: %#v, %v", revision, got, err)
		}
	}
}

func TestStoreInvalidRequestRequiresDefinitiveOutcome(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want error
	}{
		{"invalid before transaction", ErrInvalidRequest, ErrInvalidRequest},
		{"wrapped invalid", fmt.Errorf("size limit: %w", ErrInvalidRequest), ErrInvalidRequest},
		{"invalid joined with unknown", errors.Join(ErrInvalidRequest, ErrOutcomeUnknown), ErrOutcomeUnknown},
		{"invalid joined with revision conflict", errors.Join(ErrInvalidRequest, ErrRevisionConflict), ErrOutcomeUnknown},
		{"invalid joined with key conflict", errors.Join(ErrInvalidRequest, ErrIdempotencyConflict), ErrOutcomeUnknown},
		{"invalid joined with changed authorization", errors.Join(ErrInvalidRequest, ErrAuthorizationChanged), ErrOutcomeUnknown},
		{"invalid joined with transport failure", errors.Join(ErrInvalidRequest, errors.New("transport failure")), ErrOutcomeUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			store := storeFunc(func(context.Context, AtomicCommit) (CommitResult, error) {
				calls++
				return CommitResult{}, tt.err
			})
			got, err := service(t, store, allow()).Submit(context.Background(), request("key"))
			if !errors.Is(err, tt.want) || got != (CommitResult{}) || calls != 1 {
				t.Fatalf("got %#v, %v, calls %d; want %v", got, err, calls, tt.want)
			}
		})
	}
}

func TestStoreConflictOrChangedRequiresSingleCause(t *testing.T) {
	backendFailure := errors.New("backend failed")
	tests := []struct {
		name      string
		err       error
		want      error
		wantCalls int
	}{
		{"revision conflict and backend failure", errors.Join(ErrRevisionConflict, backendFailure), ErrOutcomeUnknown, 1},
		{"key conflict and backend failure", errors.Join(ErrIdempotencyConflict, backendFailure), ErrOutcomeUnknown, 1},
		{"authorization changed and backend failure", errors.Join(ErrAuthorizationChanged, backendFailure), ErrOutcomeUnknown, 1},
		{"nested conflict and backend failure", fmt.Errorf("wrapped: %w", errors.Join(ErrRevisionConflict, backendFailure)), ErrOutcomeUnknown, 1},
		{"wrapped revision conflict", fmt.Errorf("conflict: %w", ErrRevisionConflict), ErrRevisionConflict, 1},
		{"wrapped key conflict", fmt.Errorf("conflict: %w", ErrIdempotencyConflict), ErrIdempotencyConflict, 1},
		{"wrapped authorization changed", fmt.Errorf("changed: %w", ErrAuthorizationChanged), ErrAuthorizationChanged, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			store := storeFunc(func(context.Context, AtomicCommit) (CommitResult, error) {
				calls++
				return CommitResult{}, tt.err
			})
			got, err := service(t, store, allow()).Submit(context.Background(), request("key"))
			if !errors.Is(err, tt.want) || got != (CommitResult{}) || calls != tt.wantCalls {
				t.Fatalf("got %#v, %v, calls %d; want %v, calls %d", got, err, calls, tt.want, tt.wantCalls)
			}
		})
	}
}

func TestEmptyAuthorizationGrantCannotWrite(t *testing.T) {
	store := newMemoryAuthority()
	auth := authorizerFunc(func(context.Context, string, string, string) (CommitAuthorization, error) {
		return CommitAuthorization{}, nil
	})
	if got, err := service(t, store, auth).Submit(context.Background(), request("key")); !errors.Is(err, ErrAuthorizationUnknown) || got != (CommitResult{}) || store.writes != 0 {
		t.Fatalf("zero version authorization: %#v, %v", got, err)
	}
}

func TestCommitRejectsInvalidScopedGrant(t *testing.T) {
	tests := map[string]func(*CommitAuthorization){
		"tenant":      func(g *CommitAuthorization) { g.Decision.TenantID = "other" },
		"actor":       func(g *CommitAuthorization) { g.Decision.ActorID = "other" },
		"resource":    func(g *CommitAuthorization) { g.Decision.ResourceID = "other" },
		"operation":   func(g *CommitAuthorization) { g.Decision.Operation = "install" },
		"epoch":       func(g *CommitAuthorization) { g.Decision.AuthorityEpoch = "old" },
		"generation":  func(g *CommitAuthorization) { g.Decision.Generation++ },
		"snapshot":    func(g *CommitAuthorization) { g.Decision.Snapshot.StateDigest = "different" },
		"unverified":  func(g *CommitAuthorization) { g.Decision.Verified = false },
		"not allowed": func(g *CommitAuthorization) { g.Decision.Allowed = false },
		"transition": func(g *CommitAuthorization) {
			_, _, prepared, _ := fenceFixture()
			g.Fence.Fence.Phase, g.Fence.Fence.Generation, g.Fence.Fence.Operation = domain.AuthFenceTransition, 8, prepared.Operation
			g.Decision.Generation = 8
		},
		"invalid phase":         func(g *CommitAuthorization) { g.Fence.Fence.Phase = "unknown" },
		"missing trusted epoch": func(g *CommitAuthorization) { g.Epoch.Revision = 0 },
		"wrong trusted epoch":   func(g *CommitAuthorization) { g.Epoch.Epoch = "other" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			calls := 0
			store := storeFunc(func(context.Context, AtomicCommit) (CommitResult, error) {
				calls++
				return CommitResult{Revision: 1, WorkID: "leaked"}, nil
			})
			auth := authorizerFunc(func(_ context.Context, actor, tenant, resource string) (CommitAuthorization, error) {
				grant := testGrant(actor, tenant, resource, 20, 30, "epoch-1", domain.AuthFenceActive)
				mutate(&grant)
				return grant, nil
			})
			got, err := service(t, store, auth).Submit(context.Background(), request("key"))
			if !errors.Is(err, ErrAuthorizationUnknown) || got != (CommitResult{}) || calls != 0 {
				t.Fatalf("invalid grant reached authority: %#v, %v, calls %d", got, err, calls)
			}
		})
	}
}

func TestRestoredEpochCannotReplayOldFenceRevision(t *testing.T) {
	store := newMemoryAuthority()
	input := request("key")
	if _, err := service(t, store, allow()).Submit(context.Background(), input); err != nil {
		t.Fatal(err)
	}
	started, resume := make(chan struct{}), make(chan struct{})
	var once sync.Once
	guarded := storeFunc(func(ctx context.Context, req AtomicCommit) (CommitResult, error) {
		once.Do(func() { close(started); <-resume })
		return store.CommitIntent(ctx, req)
	})
	s := service(t, guarded, allow()) // stale authorizer continues to present old epoch
	type response struct {
		result CommitResult
		err    error
	}
	done := make(chan response, 1)
	go func() { result, err := s.Submit(context.Background(), input); done <- response{result, err} }()
	<-started
	store.mu.Lock()
	store.epochID = "epoch-2"
	store.epochRevision++
	// The restored etcd fence revision and authorization generation are reused.
	store.mu.Unlock()
	close(resume)
	got := <-done
	if !errors.Is(got.err, ErrAuthorizationChanged) || got.result != (CommitResult{}) || store.writes != 1 {
		t.Fatalf("old grant exposed prior result after restore: %#v", got)
	}
}

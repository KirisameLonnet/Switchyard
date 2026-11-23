package controller

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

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

func (s *memoryAuthority) LookupReplay(_ context.Context, req AtomicCommit) (CommitResult, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.matchesFence(req) {
		return CommitResult{}, false, ErrAuthorizationChanged
	}
	key := fmt.Sprintf("%d:%s%d:%s", len(req.TenantID), req.TenantID, len(req.IdempotencyKey), req.IdempotencyKey)
	old, found := s.keys[key]
	if !found {
		return CommitResult{}, false, nil
	}
	if old.digest != req.Digest {
		return CommitResult{}, false, ErrIdempotencyConflict
	}
	return old.result, true, nil
}

func (s *memoryAuthority) matchesFence(req AtomicCommit) bool {
	fence := req.AuthorizationFence
	return fence.TenantID == req.TenantID && fence.FenceRevision == s.fenceRevision && fence.EpochRevision == s.epochRevision && fence.AuthorityEpoch == s.epochID && s.phase == domain.AuthFenceActive
}

func (s *memoryAuthority) CommitIntent(_ context.Context, req AtomicCommit) (CommitResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.matchesFence(req) {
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

func (f storeFunc) LookupReplay(context.Context, AtomicCommit) (CommitResult, bool, error) {
	return CommitResult{}, false, nil
}

func (f storeFunc) CommitIntent(ctx context.Context, req AtomicCommit) (CommitResult, error) {
	return f(ctx, req)
}

type replayAndCommit struct {
	lookup func(context.Context, AtomicCommit) (CommitResult, bool, error)
	commit func(context.Context, AtomicCommit) (CommitResult, error)
}

func (s replayAndCommit) LookupReplay(ctx context.Context, req AtomicCommit) (CommitResult, bool, error) {
	return s.lookup(ctx, req)
}

func (s replayAndCommit) CommitIntent(ctx context.Context, req AtomicCommit) (CommitResult, error) {
	return s.commit(ctx, req)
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
	return CommitRequest{TenantID: "tenant-a", ResourceID: "policy", ActorID: "alice", RequestID: "request", IdempotencyKey: key, Precondition: CreateIfAbsent, Content: validIntent("tenant-a", "default")}
}

func validIntent(tenant, egress string) []byte {
	return []byte(fmt.Sprintf(`{"schemaVersion":"switchyard.intent.v1","tenantId":%q,"defaultAction":{"kind":"route","egress":%q},"rules":[],"addressGroups":[]}`, tenant, egress))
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
			r.Precondition, r.ExpectedRevision, r.Content = UpdateRevision, 1, validIntent("tenant-a", key)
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

func TestConcurrentFirstLookupStillCommitsOnce(t *testing.T) {
	store := newMemoryAuthority()
	ready := make(chan struct{}, 2)
	release := make(chan struct{})
	wrapped := replayAndCommit{
		lookup: func(ctx context.Context, r AtomicCommit) (CommitResult, bool, error) {
			result, found, err := store.LookupReplay(ctx, r)
			if err == nil && !found {
				ready <- struct{}{}
				select {
				case <-release:
				case <-ctx.Done():
					return CommitResult{}, false, ctx.Err()
				}
			}
			return result, found, err
		},
		commit: store.CommitIntent,
	}
	s := service(t, wrapped, allow())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	type outcome struct {
		result CommitResult
		err    error
	}
	results := make(chan outcome, 2)
	for i := 0; i < 2; i++ {
		go func() {
			result, err := s.Submit(ctx, request("same"))
			results <- outcome{result, err}
		}()
	}
	for i := 0; i < 2; i++ {
		select {
		case <-ready:
		case <-ctx.Done():
			close(release)
			t.Fatal("both first lookups did not complete")
		}
	}
	close(release)
	first, second := <-results, <-results
	if first.err != nil || second.err != nil || first.result != second.result || first.result.Revision != 1 || store.writes != 1 || store.work != 1 || store.audit != 1 {
		t.Fatalf("concurrent first lookups: %#v %#v, writes %d work %d audit %d", first, second, store.writes, store.work, store.audit)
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
		"content":      func(r *CommitRequest) { r.Content = validIntent("tenant-a", "changed") },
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
	otherTenant.Content = validIntent("tenant-b", "default")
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
		if !reflect.DeepEqual(item.content, validIntent("tenant-a", "default")) {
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

func TestSubmitValidatesIntentBeforeStore(t *testing.T) {
	tests := []struct {
		name    string
		content []byte
	}{
		{"cross tenant", validIntent("tenant-b", "default")},
		{"unknown schema", []byte(strings.Replace(string(validIntent("tenant-a", "default")), "switchyard.intent.v1", "switchyard.intent.v2", 1))},
		{"malformed JSON", []byte(`{"schemaVersion":`)},
		{"duplicate tenant", []byte(strings.Replace(string(validIntent("tenant-a", "default")), `"tenantId":"tenant-a"`, `"tenantId":"tenant-a","tenantId":"tenant-b"`, 1))},
		{"unknown intent field", []byte(strings.Replace(string(validIntent("tenant-a", "default")), `"rules":[]`, `"rules":[],"unknown":true`, 1))},
		{"invalid route action", []byte(strings.Replace(string(validIntent("tenant-a", "default")), `"egress":"default"`, `"egress":""`, 1))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			authCalls, storeCalls := 0, 0
			auth := authorizerFunc(func(_ context.Context, actor, tenant, resource string) (CommitAuthorization, error) {
				authCalls++
				return testGrant(actor, tenant, resource, 20, 30, "epoch-1", domain.AuthFenceActive), nil
			})
			store := storeFunc(func(context.Context, AtomicCommit) (CommitResult, error) {
				storeCalls++
				return CommitResult{Revision: 1, WorkID: "unwanted"}, nil
			})
			r := request("key")
			r.Content = tt.content
			got, err := service(t, store, auth).Submit(context.Background(), r)
			if !errors.Is(err, ErrInvalidRequest) || got != (CommitResult{}) || authCalls != 1 || storeCalls != 0 {
				t.Fatalf("invalid intent reached authority: %#v, %v, auth %d store %d", got, err, authCalls, storeCalls)
			}
		})
	}
}

func TestSubmitContentLimitBeforeCopyOrAuthorization(t *testing.T) {
	authCalls, storeCalls := 0, 0
	auth := authorizerFunc(func(_ context.Context, actor, tenant, resource string) (CommitAuthorization, error) {
		authCalls++
		return testGrant(actor, tenant, resource, 20, 30, "epoch-1", domain.AuthFenceActive), nil
	})
	store := storeFunc(func(context.Context, AtomicCommit) (CommitResult, error) {
		storeCalls++
		return CommitResult{Revision: 1, WorkID: "work"}, nil
	})
	s := service(t, store, auth)
	r := request("key")
	r.Content = append(r.Content, []byte(strings.Repeat(" ", MaxCommitIntentBytes-len(r.Content)))...)
	if _, err := s.Submit(context.Background(), r); err != nil || authCalls != 1 || storeCalls != 1 {
		t.Fatalf("limit-sized valid input rejected: %v, auth %d store %d", err, authCalls, storeCalls)
	}
	r.Content = append(r.Content, ' ')
	if got, err := s.Submit(context.Background(), r); !errors.Is(err, ErrInvalidRequest) || got != (CommitResult{}) || authCalls != 1 || storeCalls != 1 {
		t.Fatalf("oversize reached dependencies: %#v, %v, auth %d store %d", got, err, authCalls, storeCalls)
	}
}

func TestSubmitRejectsInvalidOrOversizedIDsBeforeDependencies(t *testing.T) {
	fields := map[string]func(*CommitRequest, string){
		"tenant":   func(r *CommitRequest, value string) { r.TenantID = value },
		"resource": func(r *CommitRequest, value string) { r.ResourceID = value },
		"actor":    func(r *CommitRequest, value string) { r.ActorID = value },
		"request":  func(r *CommitRequest, value string) { r.RequestID = value },
		"key":      func(r *CommitRequest, value string) { r.IdempotencyKey = value },
	}
	for field, set := range fields {
		for name, value := range map[string]string{
			"invalid UTF-8": string([]byte{0xff}),
			"too long":      strings.Repeat("x", MaxCommitIDBytes+1),
		} {
			t.Run(field+"/"+name, func(t *testing.T) {
				authCalls, storeCalls := 0, 0
				auth := authorizerFunc(func(context.Context, string, string, string) (CommitAuthorization, error) {
					authCalls++
					return CommitAuthorization{}, nil
				})
				store := storeFunc(func(context.Context, AtomicCommit) (CommitResult, error) {
					storeCalls++
					return CommitResult{}, nil
				})
				r := request("key")
				set(&r, value)
				got, err := service(t, store, auth).Submit(context.Background(), r)
				if !errors.Is(err, ErrInvalidRequest) || got != (CommitResult{}) || authCalls != 0 || storeCalls != 0 {
					t.Fatalf("invalid ID reached dependencies: %#v, %v, auth %d store %d", got, err, authCalls, storeCalls)
				}
			})
		}
	}
}

func TestSubmitFreezesValidatedBytesAcrossAuthorizationAndRetry(t *testing.T) {
	r := request("key")
	want := append([]byte(nil), r.Content...)
	auth := authorizerFunc(func(_ context.Context, actor, tenant, resource string) (CommitAuthorization, error) {
		// Model a caller changing its original buffer during authorization.
		r.Content[0] = '!'
		return testGrant(actor, tenant, resource, 20, 30, "epoch-1", domain.AuthFenceActive), nil
	})
	calls := 0
	store := storeFunc(func(_ context.Context, tx AtomicCommit) (CommitResult, error) {
		calls++
		if !reflect.DeepEqual(tx.Content, want) || commitDigest(tx) != tx.Digest {
			t.Errorf("store did not receive the validated frozen bytes: %#v", tx)
		}
		if calls == 1 {
			// A failed attempt must not change bytes passed to a later retry.
			tx.Content[0] = '!'
			return CommitResult{}, ErrAuthorizationChanged
		}
		return CommitResult{Revision: 1, WorkID: "work"}, nil
	})
	got, err := service(t, store, auth).Submit(context.Background(), r)
	if err != nil || got.Revision != 1 || calls != 2 {
		t.Fatalf("retry failed: %#v, %v, calls %d", got, err, calls)
	}
}

func TestSubmitCancellationBeforeAuthority(t *testing.T) {
	for _, duringAuth := range []bool{false, true} {
		t.Run(fmt.Sprintf("during-auth=%v", duringAuth), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			store := storeFunc(func(context.Context, AtomicCommit) (CommitResult, error) { calls++; return CommitResult{}, nil })
			auth := authorizerFunc(func(_ context.Context, actor, tenant, resource string) (CommitAuthorization, error) {
				if duringAuth {
					cancel()
				}
				return testGrant(actor, tenant, resource, 20, 30, "epoch-1", domain.AuthFenceActive), nil
			})
			if !duringAuth {
				cancel()
			}
			got, err := service(t, store, auth).Submit(ctx, request("key"))
			if !errors.Is(err, context.Canceled) || got != (CommitResult{}) || calls != 0 {
				t.Fatalf("canceled request reached authority: %#v, %v, calls %d", got, err, calls)
			}
		})
	}
}

func TestCommittedLegacyIntentReplaysBeforeCurrentValidation(t *testing.T) {
	store := newMemoryAuthority()
	r := request("legacy")
	r.Content = []byte(`{"schemaVersion":"switchyard.intent.v0","tenantId":"tenant-a"}`)
	tx := AtomicCommit{TenantID: r.TenantID, ResourceID: r.ResourceID, ActorID: r.ActorID, Precondition: r.Precondition, ExpectedRevision: r.ExpectedRevision, Content: r.Content}
	key := fmt.Sprintf("%d:%s%d:%s", len(r.TenantID), r.TenantID, len(r.IdempotencyKey), r.IdempotencyKey)
	want := CommitResult{Revision: 1, WorkID: "prior-work"}
	store.keys[key] = storedCommit{digest: commitDigest(tx), result: want}
	s := service(t, store, allow())
	got, err := s.Submit(context.Background(), r)
	if err != nil || got != want || store.writes != 0 {
		t.Fatalf("legacy committed request did not replay: %#v, %v", got, err)
	}
	changed := r
	changed.Content = []byte(`{"schemaVersion":"switchyard.intent.v0","tenantId":"different"}`)
	if got, err = s.Submit(context.Background(), changed); !errors.Is(err, ErrIdempotencyConflict) || got != (CommitResult{}) || store.writes != 0 {
		t.Fatalf("changed legacy request did not conflict: %#v, %v", got, err)
	}
	store.phase = domain.AuthFenceTransition
	if got, err = s.Submit(context.Background(), r); !errors.Is(err, ErrAuthorizationChanged) || got != (CommitResult{}) || store.writes != 0 {
		t.Fatalf("closed fence exposed legacy result: %#v, %v", got, err)
	}
}

func TestLookupReplayErrorsFailClosed(t *testing.T) {
	tests := []struct {
		name       string
		result     CommitResult
		found      bool
		err        error
		want       error
		lookupCall int
	}{
		{"read unavailable", CommitResult{}, false, errors.New("backend failure"), ErrOutcomeUnknown, 1},
		{"joined change and failure", CommitResult{}, false, errors.Join(ErrAuthorizationChanged, errors.New("backend failure")), ErrOutcomeUnknown, 1},
		{"change only", CommitResult{}, false, ErrAuthorizationChanged, ErrAuthorizationChanged, 2},
		{"valid key conflict", CommitResult{}, false, fmt.Errorf("conflict: %w", ErrIdempotencyConflict), ErrIdempotencyConflict, 1},
		{"lookup revision conflict is invalid", CommitResult{}, false, ErrRevisionConflict, ErrOutcomeUnknown, 1},
		{"error with claimed result", CommitResult{Revision: 1, WorkID: "work"}, true, ErrAuthorizationChanged, ErrOutcomeUnknown, 1},
		{"missing key with result", CommitResult{Revision: 1, WorkID: "work"}, false, nil, ErrOutcomeUnknown, 1},
		{"found invalid result", CommitResult{Revision: 0, WorkID: "work"}, true, nil, ErrOutcomeUnknown, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lookups, writes := 0, 0
			store := replayAndCommit{
				lookup: func(context.Context, AtomicCommit) (CommitResult, bool, error) {
					lookups++
					return tt.result, tt.found, tt.err
				},
				commit: func(context.Context, AtomicCommit) (CommitResult, error) { writes++; return CommitResult{}, nil },
			}
			got, err := service(t, store, allow()).Submit(context.Background(), request("key"))
			if !errors.Is(err, tt.want) || got != (CommitResult{}) || lookups != tt.lookupCall || writes != 0 {
				t.Fatalf("got %#v, %v, lookups %d writes %d", got, err, lookups, writes)
			}
		})
	}
}

func TestCommitDependenciesRejectTypedNilAndZeroService(t *testing.T) {
	var nilStore *memoryAuthority
	var nilAuth authorizerFunc
	if s, err := NewCommitService(nilStore, allow()); err == nil || s != nil {
		t.Fatalf("typed nil store accepted: %#v, %v", s, err)
	}
	if s, err := NewCommitService(newMemoryAuthority(), nilAuth); err == nil || s != nil {
		t.Fatalf("typed nil authorizer accepted: %#v, %v", s, err)
	}
	var nilService *CommitService
	for _, s := range []*CommitService{nilService, {}} {
		if got, err := s.Submit(context.Background(), request("key")); !errors.Is(err, ErrServiceNotConfigured) || got != (CommitResult{}) {
			t.Fatalf("unconfigured service: %#v, %v", got, err)
		}
	}
	if got, err := service(t, newMemoryAuthority(), allow()).Submit(nil, request("key")); !errors.Is(err, ErrInvalidRequest) || got != (CommitResult{}) {
		t.Fatalf("nil context: %#v, %v", got, err)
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

package controller

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"switchyard/internal/domain"
)

type workAuthFunc func(context.Context, string, string, string) (CommitAuthorization, error)

func (f workAuthFunc) AuthorizeWorkRead(ctx context.Context, actor, tenant, resource string) (CommitAuthorization, error) {
	return f(ctx, actor, tenant, resource)
}

type workStoreFunc func(context.Context, AtomicWorkRead) (WorkRecord, bool, error)

func (f workStoreFunc) LookupWork(ctx context.Context, request AtomicWorkRead) (WorkRecord, bool, error) {
	return f(ctx, request)
}

func workGrant(actor, tenant, resource string) CommitAuthorization {
	fence, epoch, _, _ := fenceFixture()
	fence.Fence.TenantID = tenant
	epoch.TenantID = tenant
	decision := decisionFor(fence.Fence)
	decision.ActorID = actor
	decision.ResourceID = resource
	decision.Operation = WorkReadOperation
	return CommitAuthorization{Fence: fence, Epoch: epoch, Decision: decision}
}
func workRequest() WorkQueryRequest {
	return WorkQueryRequest{TenantID: "tenant", ResourceID: "resource", ActorID: "actor", WorkID: "work-1"}
}
func workRecord() WorkRecord {
	return WorkRecord{TenantID: "tenant", ResourceID: "resource", WorkID: "work-1", Revision: 7}
}

func TestWorkListAllowsOnlyFirstPageAuthoritativeAbsence(t *testing.T) {
	request := ListWorkRequest{TenantID: "tenant", ResourceID: "resource", ActorID: "actor", PageSize: 4}
	if !validWorkPage(WorkPage{}, request) {
		t.Fatal("a proven empty resource must be a usable first page")
	}
	if validWorkPage(WorkPage{NextBeforeRevision: 1}, request) || validWorkPage(WorkPage{Items: []WorkRecord{workRecord()}}, request) {
		t.Fatal("absence with history or a continuation is inconsistent")
	}
	request.BeforeRevision = 1
	if validWorkPage(WorkPage{}, request) {
		t.Fatal("an absent resource cannot resume an earlier snapshot")
	}
}
func goodWorkAuth() WorkReadAuthorizer {
	return workAuthFunc(func(_ context.Context, actor, tenant, resource string) (CommitAuthorization, error) {
		return workGrant(actor, tenant, resource), nil
	})
}

func TestWorkQueryAuthorizesReadBeforeStorage(t *testing.T) {
	var calls int
	store := workStoreFunc(func(_ context.Context, r AtomicWorkRead) (WorkRecord, bool, error) {
		calls++
		if r.TenantID != "tenant" || r.ResourceID != "resource" || r.WorkID != "work-1" || r.AuthorizationFence.TenantID != "tenant" || r.AuthorizationFence.FenceRevision != 20 || r.AuthorizationFence.EpochRevision != 30 {
			t.Fatal("scope or fence mismatch")
		}
		return workRecord(), true, nil
	})
	service, err := NewWorkQueryService(store, goodWorkAuth())
	if err != nil {
		t.Fatal(err)
	}
	got, err := service.Get(context.Background(), workRequest())
	if err != nil || got != workRecord() || calls != 1 {
		t.Fatalf("get %#v %v", got, err)
	}
	for _, tc := range []struct {
		name string
		auth WorkReadAuthorizer
		want error
	}{
		{"denied", workAuthFunc(func(context.Context, string, string, string) (CommitAuthorization, error) {
			return CommitAuthorization{}, ErrForbidden
		}), ErrForbidden},
		{"failure", workAuthFunc(func(context.Context, string, string, string) (CommitAuthorization, error) {
			return CommitAuthorization{}, errors.New("private")
		}), ErrAuthorizationUnknown},
		{"mixed denial", workAuthFunc(func(context.Context, string, string, string) (CommitAuthorization, error) {
			return CommitAuthorization{}, errors.Join(ErrForbidden, errors.New("private"))
		}), ErrAuthorizationUnknown},
		{"denial with grant", workAuthFunc(func(_ context.Context, a, t, r string) (CommitAuthorization, error) {
			return workGrant(a, t, r), ErrForbidden
		}), ErrAuthorizationUnknown},
		{"write permission is not read", workAuthFunc(func(_ context.Context, a, t, r string) (CommitAuthorization, error) {
			g := workGrant(a, t, r)
			g.Decision.Operation = CommitIntentOperation
			return g, nil
		}), ErrAuthorizationUnknown},
		{"different resource", workAuthFunc(func(_ context.Context, a, t, r string) (CommitAuthorization, error) {
			g := workGrant(a, t, r)
			g.Decision.ResourceID = "other"
			return g, nil
		}), ErrAuthorizationUnknown},
		{"inactive fence", workAuthFunc(func(_ context.Context, a, t, r string) (CommitAuthorization, error) {
			g := workGrant(a, t, r)
			g.Fence.Fence.Phase = domain.AuthFenceTransition
			return g, nil
		}), ErrAuthorizationUnknown},
		{"unverified", workAuthFunc(func(_ context.Context, a, t, r string) (CommitAuthorization, error) {
			g := workGrant(a, t, r)
			g.Decision.Verified = false
			return g, nil
		}), ErrAuthorizationUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, err := NewWorkQueryService(store, tc.auth)
			if err != nil {
				t.Fatal(err)
			}
			before := calls
			got, err := svc.Get(context.Background(), workRequest())
			if !errors.Is(err, tc.want) || got != (WorkRecord{}) || calls != before {
				t.Fatalf("unexpected auth outcome %v", err)
			}
		})
	}
}

func TestWorkQueryRejectsAmbiguousAndOutOfScopeRecords(t *testing.T) {
	for _, tc := range []struct {
		name      string
		record    WorkRecord
		found     bool
		err, want error
	}{
		{"not found", WorkRecord{}, false, nil, ErrWorkNotFound},
		{"other tenant", WorkRecord{TenantID: "other", ResourceID: "resource", WorkID: "work-1", Revision: 1}, true, nil, ErrOutcomeUnknown},
		{"other resource", WorkRecord{TenantID: "tenant", ResourceID: "other", WorkID: "work-1", Revision: 1}, true, nil, ErrOutcomeUnknown},
		{"other work", WorkRecord{TenantID: "tenant", ResourceID: "resource", WorkID: "other", Revision: 1}, true, nil, ErrOutcomeUnknown},
		{"zero revision", WorkRecord{TenantID: "tenant", ResourceID: "resource", WorkID: "work-1"}, true, nil, ErrOutcomeUnknown},
		{"not found with data", workRecord(), false, nil, ErrOutcomeUnknown},
		{"error with data", workRecord(), true, ErrAuthorizationChanged, ErrOutcomeUnknown},
		{"error with found", WorkRecord{}, true, ErrAuthorizationChanged, ErrOutcomeUnknown},
		{"mixed changed and failure", WorkRecord{}, false, errors.Join(ErrAuthorizationChanged, errors.New("private")), ErrOutcomeUnknown},
		{"unexpected storage error", WorkRecord{}, false, errors.New("private"), ErrOutcomeUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, _ := NewWorkQueryService(workStoreFunc(func(context.Context, AtomicWorkRead) (WorkRecord, bool, error) { return tc.record, tc.found, tc.err }), goodWorkAuth())
			got, err := svc.Get(context.Background(), workRequest())
			if !errors.Is(err, tc.want) || got != (WorkRecord{}) || strings.Contains(err.Error(), "private") {
				t.Fatalf("invalid result: %v", err)
			}
		})
	}
}

func TestWorkQueryReauthorizesOnChangedFence(t *testing.T) {
	var authCalls, reads int
	auth := workAuthFunc(func(_ context.Context, actor, tenant, resource string) (CommitAuthorization, error) {
		authCalls++
		grant := workGrant(actor, tenant, resource)
		grant.Fence.Revision += uint64(authCalls - 1)
		return grant, nil
	})
	store := workStoreFunc(func(_ context.Context, r AtomicWorkRead) (WorkRecord, bool, error) {
		reads++
		if r.AuthorizationFence.FenceRevision != uint64(19+authCalls) {
			t.Fatal("did not use fresh fence")
		}
		if reads == 1 {
			return WorkRecord{}, false, ErrAuthorizationChanged
		}
		return workRecord(), true, nil
	})
	svc, _ := NewWorkQueryService(store, auth)
	got, err := svc.Get(context.Background(), workRequest())
	if err != nil || got != workRecord() || authCalls != 2 || reads != 2 {
		t.Fatalf("retry failed %v", err)
	}
	authCalls, reads = 0, 0
	store = workStoreFunc(func(context.Context, AtomicWorkRead) (WorkRecord, bool, error) {
		reads++
		return WorkRecord{}, false, ErrAuthorizationChanged
	})
	svc, _ = NewWorkQueryService(store, auth)
	got, err = svc.Get(context.Background(), workRequest())
	if err != ErrAuthorizationChanged || got != (WorkRecord{}) || authCalls != 2 || reads != 2 {
		t.Fatalf("retry unbounded: %v", err)
	}
	authCalls, reads = 0, 0
	auth = workAuthFunc(func(_ context.Context, a, t, r string) (CommitAuthorization, error) {
		authCalls++
		if authCalls == 2 {
			return CommitAuthorization{}, ErrForbidden
		}
		return workGrant(a, t, r), nil
	})
	svc, _ = NewWorkQueryService(store, auth)
	got, err = svc.Get(context.Background(), workRequest())
	if err != ErrForbidden || got != (WorkRecord{}) || authCalls != 2 || reads != 1 {
		t.Fatalf("denied retry read storage: %v", err)
	}
}

func TestWorkQueryCancellationWinsOverStoreError(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		record WorkRecord
		found  bool
		retry  bool
	}{
		{name: "changed fence", err: ErrAuthorizationChanged},
		{name: "ordinary error", err: errors.New("private")},
		{name: "changed fence on retry", err: ErrAuthorizationChanged, retry: true},
		{name: "contradictory record", err: ErrAuthorizationChanged, record: workRecord(), found: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var authCalls, reads int
			auth := workAuthFunc(func(_ context.Context, a, tenant, resource string) (CommitAuthorization, error) {
				authCalls++
				return workGrant(a, tenant, resource), nil
			})
			store := workStoreFunc(func(context.Context, AtomicWorkRead) (WorkRecord, bool, error) {
				reads++
				if tc.retry && reads == 1 {
					return WorkRecord{}, false, ErrAuthorizationChanged
				}
				cancel()
				return tc.record, tc.found, tc.err
			})
			svc, err := NewWorkQueryService(store, auth)
			if err != nil {
				t.Fatal(err)
			}
			got, err := svc.Get(ctx, workRequest())
			wantCalls := 1
			if tc.retry {
				wantCalls = 2
			}
			if !errors.Is(err, context.Canceled) || got != (WorkRecord{}) || authCalls != wantCalls || reads != wantCalls {
				t.Fatalf("cancellation lost or result disclosed: record=%+v err=%v auth=%d reads=%d", got, err, authCalls, reads)
			}
		})
	}
}

func TestWorkQueryInvalidCancellationAndConcurrency(t *testing.T) {
	var reads atomic.Int32
	store := workStoreFunc(func(context.Context, AtomicWorkRead) (WorkRecord, bool, error) {
		reads.Add(1)
		return workRecord(), true, nil
	})
	svc, _ := NewWorkQueryService(store, goodWorkAuth())
	for _, change := range []func(*WorkQueryRequest){func(r *WorkQueryRequest) { r.TenantID = "" }, func(r *WorkQueryRequest) { r.ResourceID = "  " }, func(r *WorkQueryRequest) { r.ActorID = "\xff" }, func(r *WorkQueryRequest) { r.WorkID = strings.Repeat("x", MaxCommitIDBytes+1) }} {
		r := workRequest()
		change(&r)
		if got, err := svc.Get(context.Background(), r); err != ErrInvalidRequest || got != (WorkRecord{}) {
			t.Fatalf("invalid accepted: %v", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := svc.Get(ctx, workRequest()); !errors.Is(err, context.Canceled) {
		t.Fatal("pre-cancellation lost")
	}
	ctx, cancel = context.WithCancel(context.Background())
	cancelling := workStoreFunc(func(context.Context, AtomicWorkRead) (WorkRecord, bool, error) {
		cancel()
		return workRecord(), true, nil
	})
	svc, _ = NewWorkQueryService(cancelling, goodWorkAuth())
	if got, err := svc.Get(ctx, workRequest()); !errors.Is(err, context.Canceled) || got != (WorkRecord{}) {
		t.Fatal("cancelled read disclosed result")
	}
	if reads.Load() != 0 {
		t.Fatal("invalid requests reached storage")
	}
	svc, _ = NewWorkQueryService(store, goodWorkAuth())
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				got, err := svc.Get(context.Background(), workRequest())
				if err != nil || got != workRecord() {
					t.Error("concurrent read failed")
					return
				}
			}
		}()
	}
	wg.Wait()
}

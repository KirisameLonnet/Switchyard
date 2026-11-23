package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"
)

type intentReadAuthFunc func(context.Context, string, string, string) (CommitAuthorization, error)

func (f intentReadAuthFunc) AuthorizeIntentRead(ctx context.Context, actor, tenant, resource string) (CommitAuthorization, error) {
	return f(ctx, actor, tenant, resource)
}

type currentIntentStoreFunc func(context.Context, AtomicIntentRead) (CurrentIntentRecord, bool, error)

func (f currentIntentStoreFunc) LookupCurrentIntent(ctx context.Context, request AtomicIntentRead) (CurrentIntentRecord, bool, error) {
	return f(ctx, request)
}

func intentGrant(actor, tenant, resource string) CommitAuthorization {
	g := workGrant(actor, tenant, resource)
	g.Decision.Operation = IntentReadOperation
	return g
}

func goodIntentReadAuth() IntentReadAuthorizer {
	return intentReadAuthFunc(func(_ context.Context, actor, tenant, resource string) (CommitAuthorization, error) {
		return intentGrant(actor, tenant, resource), nil
	})
}

func currentRecord() CurrentIntentRecord {
	content := []byte(`{"example":true}`)
	digest := sha256.Sum256(content)
	return CurrentIntentRecord{TenantID: "tenant", ResourceID: "resource", Revision: 7, Digest: hex.EncodeToString(digest[:]), Content: content}
}

func currentRequest() CurrentIntentRequest {
	return CurrentIntentRequest{TenantID: "tenant", ResourceID: "resource", ActorID: "actor"}
}

func TestCurrentIntentAuthorizesBeforeReadAndCopiesContent(t *testing.T) {
	saved := currentRecord()
	var calls int
	store := currentIntentStoreFunc(func(_ context.Context, request AtomicIntentRead) (CurrentIntentRecord, bool, error) {
		calls++
		if request.TenantID != "tenant" || request.ResourceID != "resource" || request.AuthorizationFence.TenantID != "tenant" || request.AuthorizationFence.FenceRevision != 20 || request.AuthorizationFence.EpochRevision != 30 {
			t.Fatal("scope or authorization fence mismatch")
		}
		return saved, true, nil
	})
	svc, err := NewCurrentIntentService(store, goodIntentReadAuth())
	if err != nil {
		t.Fatal(err)
	}
	got, err := svc.Get(context.Background(), currentRequest())
	if err != nil || got.Revision != 7 || string(got.Content) != string(saved.Content) || calls != 1 {
		t.Fatalf("valid read failed: %v", err)
	}
	got.Content[0] ^= 1
	if string(saved.Content) != `{"example":true}` {
		t.Fatal("result aliases store content")
	}
	for _, tc := range []struct {
		name string
		auth IntentReadAuthorizer
		want error
	}{
		{"denied", intentReadAuthFunc(func(context.Context, string, string, string) (CommitAuthorization, error) {
			return CommitAuthorization{}, ErrForbidden
		}), ErrForbidden},
		{"mixed error", intentReadAuthFunc(func(context.Context, string, string, string) (CommitAuthorization, error) {
			return CommitAuthorization{}, errors.Join(ErrForbidden, errors.New("private"))
		}), ErrAuthorizationUnknown},
		{"grant with error", intentReadAuthFunc(func(_ context.Context, a, t, r string) (CommitAuthorization, error) {
			return intentGrant(a, t, r), ErrForbidden
		}), ErrAuthorizationUnknown},
		{"write grant", intentReadAuthFunc(func(_ context.Context, a, t, r string) (CommitAuthorization, error) {
			g := intentGrant(a, t, r)
			g.Decision.Operation = CommitIntentOperation
			return g, nil
		}), ErrAuthorizationUnknown},
		{"wrong resource", intentReadAuthFunc(func(_ context.Context, a, t, r string) (CommitAuthorization, error) {
			g := intentGrant(a, t, r)
			g.Decision.ResourceID = "other"
			return g, nil
		}), ErrAuthorizationUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, _ := NewCurrentIntentService(store, tc.auth)
			before := calls
			got, err := svc.Get(context.Background(), currentRequest())
			if !errors.Is(err, tc.want) || !emptyIntentRecord(got) || calls != before {
				t.Fatalf("authorization failed: %v", err)
			}
		})
	}
}

func TestCurrentIntentRejectsUncertainRecords(t *testing.T) {
	valid := currentRecord()
	for _, tc := range []struct {
		name      string
		record    CurrentIntentRecord
		found     bool
		err, want error
	}{
		{"not found", CurrentIntentRecord{}, false, nil, ErrIntentNotFound},
		{"not found with empty bytes", CurrentIntentRecord{Content: []byte{}}, false, nil, ErrOutcomeUnknown},
		{"not found with data", valid, false, nil, ErrOutcomeUnknown},
		{"error with data", valid, true, ErrAuthorizationChanged, ErrOutcomeUnknown},
		{"found with error", CurrentIntentRecord{}, true, ErrAuthorizationChanged, ErrOutcomeUnknown},
		{"mixed error", CurrentIntentRecord{}, false, errors.Join(ErrAuthorizationChanged, errors.New("private")), ErrOutcomeUnknown},
		{"store error", CurrentIntentRecord{}, false, errors.New("private"), ErrOutcomeUnknown},
		{"wrong tenant", CurrentIntentRecord{TenantID: "other", ResourceID: valid.ResourceID, Revision: valid.Revision, Digest: valid.Digest, Content: valid.Content}, true, nil, ErrOutcomeUnknown},
		{"wrong resource", CurrentIntentRecord{TenantID: valid.TenantID, ResourceID: "other", Revision: valid.Revision, Digest: valid.Digest, Content: valid.Content}, true, nil, ErrOutcomeUnknown},
		{"zero revision", CurrentIntentRecord{TenantID: valid.TenantID, ResourceID: valid.ResourceID, Digest: valid.Digest, Content: valid.Content}, true, nil, ErrOutcomeUnknown},
		{"bad digest", CurrentIntentRecord{TenantID: valid.TenantID, ResourceID: valid.ResourceID, Revision: valid.Revision, Digest: strings.ToUpper(valid.Digest), Content: valid.Content}, true, nil, ErrOutcomeUnknown},
		{"empty content", CurrentIntentRecord{TenantID: valid.TenantID, ResourceID: valid.ResourceID, Revision: valid.Revision, Digest: valid.Digest}, true, nil, ErrOutcomeUnknown},
		{"oversize content", CurrentIntentRecord{TenantID: valid.TenantID, ResourceID: valid.ResourceID, Revision: valid.Revision, Digest: valid.Digest, Content: make([]byte, MaxCommitIntentBytes+1)}, true, nil, ErrOutcomeUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, _ := NewCurrentIntentService(currentIntentStoreFunc(func(context.Context, AtomicIntentRead) (CurrentIntentRecord, bool, error) {
				return tc.record, tc.found, tc.err
			}), goodIntentReadAuth())
			got, err := svc.Get(context.Background(), currentRequest())
			if !errors.Is(err, tc.want) || !emptyIntentRecord(got) || strings.Contains(err.Error(), "private") {
				t.Fatalf("incorrect or leaked result: %v", err)
			}
		})
	}
}

func TestCurrentIntentReauthorizationAndCancellation(t *testing.T) {
	for _, cancelOnSecond := range []bool{false, true} {
		t.Run(map[bool]string{false: "retry succeeds", true: "cancel after retry"}[cancelOnSecond], func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			auths, reads := 0, 0
			auth := intentReadAuthFunc(func(_ context.Context, a, t, r string) (CommitAuthorization, error) {
				auths++
				return intentGrant(a, t, r), nil
			})
			store := currentIntentStoreFunc(func(context.Context, AtomicIntentRead) (CurrentIntentRecord, bool, error) {
				reads++
				if reads == 1 {
					return CurrentIntentRecord{}, false, ErrAuthorizationChanged
				}
				if cancelOnSecond {
					cancel()
					return currentRecord(), true, ErrAuthorizationChanged
				}
				return currentRecord(), true, nil
			})
			svc, _ := NewCurrentIntentService(store, auth)
			got, err := svc.Get(ctx, currentRequest())
			if auths != 2 || reads != 2 {
				t.Fatal("retry count incorrect")
			}
			if cancelOnSecond {
				if !errors.Is(err, context.Canceled) || !emptyIntentRecord(got) {
					t.Fatal("cancellation disclosed data")
				}
			} else if err != nil || got.Revision != 7 {
				t.Fatalf("retry failed: %v", err)
			}
		})
	}
	reads := 0
	svc, _ := NewCurrentIntentService(currentIntentStoreFunc(func(context.Context, AtomicIntentRead) (CurrentIntentRecord, bool, error) {
		reads++
		return CurrentIntentRecord{}, false, ErrAuthorizationChanged
	}), goodIntentReadAuth())
	got, err := svc.Get(context.Background(), currentRequest())
	if err != ErrAuthorizationChanged || !emptyIntentRecord(got) || reads != 2 {
		t.Fatal("fence retries not bounded")
	}
}

func TestCurrentIntentConcurrentReads(t *testing.T) {
	svc, _ := NewCurrentIntentService(currentIntentStoreFunc(func(context.Context, AtomicIntentRead) (CurrentIntentRecord, bool, error) {
		return currentRecord(), true, nil
	}), goodIntentReadAuth())
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				got, err := svc.Get(context.Background(), currentRequest())
				if err != nil || got.Revision != 7 {
					t.Error("concurrent read failed")
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestCurrentIntentInvalidAndCancelledRequestsDoNotRead(t *testing.T) {
	reads := 0
	svc, _ := NewCurrentIntentService(currentIntentStoreFunc(func(context.Context, AtomicIntentRead) (CurrentIntentRecord, bool, error) {
		reads++
		return currentRecord(), true, nil
	}), goodIntentReadAuth())
	for _, change := range []func(*CurrentIntentRequest){
		func(r *CurrentIntentRequest) { r.TenantID = "" },
		func(r *CurrentIntentRequest) { r.ResourceID = " " },
		func(r *CurrentIntentRequest) { r.ActorID = "\xff" },
		func(r *CurrentIntentRequest) { r.ActorID = strings.Repeat("a", MaxCommitIDBytes+1) },
	} {
		r := currentRequest()
		change(&r)
		if got, err := svc.Get(context.Background(), r); err != ErrInvalidRequest || !emptyIntentRecord(got) {
			t.Fatal("invalid request accepted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got, err := svc.Get(ctx, currentRequest()); !errors.Is(err, context.Canceled) || !emptyIntentRecord(got) {
		t.Fatal("cancelled request accepted")
	}
	if reads != 0 {
		t.Fatal("invalid request touched storage")
	}
}

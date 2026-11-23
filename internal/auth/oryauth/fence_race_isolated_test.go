//go:build switchyard_isolated_test

package oryauth

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/controller"
)

type countingFenceAuthorizer struct {
	base   isolatedGrant
	allows atomic.Int32
}

func (a *countingFenceAuthorizer) AuthorizeCommit(ctx context.Context, actor, tenant, resource string) (controller.CommitAuthorization, error) {
	grant, err := a.base.AuthorizeCommit(ctx, actor, tenant, resource)
	if err == nil {
		a.allows.Add(1)
	}
	return grant, err
}

type fenceRaceStore struct {
	base         controller.CommitStore
	beforeLookup func(context.Context) error
	lookupMisses atomic.Int32
	commitCalls  atomic.Int32
}

func (s *fenceRaceStore) LookupReplay(ctx context.Context, r controller.AtomicCommit) (controller.CommitResult, bool, error) {
	if s.beforeLookup != nil {
		if err := s.beforeLookup(ctx); err != nil {
			return controller.CommitResult{}, false, err
		}
	}
	result, found, err := s.base.LookupReplay(ctx, r)
	if err == nil && !found {
		s.lookupMisses.Add(1)
	}
	return result, found, err
}

func (s *fenceRaceStore) CommitIntent(ctx context.Context, r controller.AtomicCommit) (controller.CommitResult, error) {
	s.commitCalls.Add(1)
	return s.base.CommitIntent(ctx, r)
}

// Called from the existing isolated Ory test: the script intentionally runs
// only TestIsolatedLocalAccount. Each case starts its own guarded fresh etcd.
func runFenceRaceTests(t *testing.T, actor string) {
	t.Helper()
	for _, phase := range []string{"replay", "write"} {
		if ok := t.Run("fence-race-"+phase, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			evaluator, snapshot := isolatedPolicy(t, actor)
			fixture, err := etcd.NewIsolated524(snapshot)
			if err != nil {
				t.Fatal("isolated fixture unavailable")
			}
			defer fixture.Close()
			auth := &countingFenceAuthorizer{base: isolatedGrant{evaluator: evaluator, base: fixture.Grant, expected: snapshot}}
			request := controller.CommitRequest{TenantID: "tenant-a", ResourceID: "resource-a", ActorID: actor, RequestID: "fence-race", IdempotencyKey: "race-replay", Precondition: controller.CreateIfAbsent, Content: []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","defaultAction":{"kind":"block"},"rules":[],"addressGroups":[]}`)}
			if phase == "replay" {
				seed, err := controller.NewCommitService(fixture.Store, auth)
				if err != nil {
					t.Fatal(err)
				}
				result, err := seed.Submit(ctx, request)
				if err != nil || result.Revision != 1 || result.WorkID == "" {
					t.Fatal("failed to seed replay record")
				}
			}
			before, err := fixture.Capture(ctx)
			if err != nil {
				t.Fatal("failed to capture fixture")
			}
			auth.allows.Store(0)
			store := &fenceRaceStore{base: fixture.Store}
			var replayAfter [32]byte
			var switched bool
			if phase == "replay" {
				store.beforeLookup = func(ctx context.Context) error {
					if switched {
						return nil
					}
					if auth.allows.Load() == 0 {
						return errors.New("fixture OPA allow missing")
					}
					switched = true
					if err := fixture.CloseFixtureFence(ctx); err != nil {
						return err
					}
					var err error
					replayAfter, err = fixture.Snapshot(ctx)
					return err
				}
			} else {
				request.IdempotencyKey = "race-commit"
				if err := fixture.ArmFenceRace(); err != nil {
					t.Fatal("failed to arm write race")
				}
			}
			service, err := controller.NewCommitService(store, auth)
			if err != nil {
				t.Fatal(err)
			}
			result, err := service.Submit(ctx, request)
			if !errors.Is(err, controller.ErrAuthorizationChanged) || result != (controller.CommitResult{}) || auth.allows.Load() == 0 {
				t.Fatalf("stale grant was not rejected without a result: error=%v, result=%+v, allows=%d", err, result, auth.allows.Load())
			}
			var after [32]byte
			if phase == "replay" {
				if !switched || store.commitCalls.Load() != 0 || replayAfter == ([32]byte{}) {
					t.Fatal("replay race did not run at expected point")
				}
				after = replayAfter
			} else {
				if store.lookupMisses.Load() != 1 || store.commitCalls.Load() != 1 {
					t.Fatal("write race did not follow a successful lookup miss")
				}
				after, err = fixture.FenceRaceSnapshot()
				if err != nil {
					t.Fatal("write transaction was not intercepted")
				}
			}
			final, err := fixture.Snapshot(ctx)
			if err != nil || final != after || fixture.VerifyFenceOnly(ctx, before) != nil {
				t.Fatal("unexpected fixture state after fence race")
			}
		}); !ok {
			t.Fatal("isolated fence race failed")
		}
	}
}

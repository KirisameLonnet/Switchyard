//go:build switchyard_isolated_test

package oryauth

import (
	"context"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/controller"
	"sync/atomic"
	"testing"
	"time"
)

type unknownFixtureStore struct {
	store   controller.CommitStore
	unknown atomic.Bool
}

func (s *unknownFixtureStore) LookupReplay(ctx context.Context, r controller.AtomicCommit) (controller.CommitResult, bool, error) {
	if s.unknown.Load() {
		return controller.CommitResult{}, false, controller.ErrOutcomeUnknown
	}
	return s.store.LookupReplay(ctx, r)
}
func (s *unknownFixtureStore) CommitIntent(ctx context.Context, r controller.AtomicCommit) (controller.CommitResult, error) {
	if s.unknown.Load() {
		return controller.CommitResult{}, controller.ErrOutcomeUnknown
	}
	return s.store.CommitIntent(ctx, r)
}

func isolatedEtcdRelease(t *testing.T, auth *Authenticator, actor, cookie string) func() {
	t.Helper()
	runFenceRaceTests(t, actor)
	runIsolatedWorkRead(t, auth, actor, cookie)
	runIsolatedCurrentIntent(t, auth, actor, cookie)
	runIsolatedPreview(t, auth, actor, cookie)
	evaluator, snapshotPolicy := isolatedPolicy(t, actor)
	f, err := etcd.NewIsolated524(snapshotPolicy)
	if err != nil {
		t.Fatalf("isolated etcd fixture unavailable: %v", err)
	}
	t.Cleanup(f.Close)
	s := &unknownFixtureStore{store: f.Store}
	count := func() uint64 {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		n, err := f.CurrentRevision(ctx)
		if err != nil {
			t.Fatal("fixture authority unavailable")
		}
		return n
	}
	snapshot := func() [32]byte {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		value, err := f.Snapshot(ctx)
		if err != nil {
			t.Fatal("fixture snapshot unavailable")
		}
		return value
	}
	beforeConcurrent := func() func(string, string, []byte) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		state, err := f.Capture(ctx)
		if err != nil {
			t.Fatal("fixture state unavailable")
		}
		if err := f.ArmConcurrent(state); err != nil {
			t.Fatal("fixture write barrier unavailable")
		}
		return func(winnerKey, winnerWork string, winnerContent []byte) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := f.VerifyOneUpdate(ctx, state, winnerKey, winnerWork, actor, winnerContent); err != nil {
				t.Fatal("unexpected fixture changes after concurrent requests")
			}
		}
	}
	return isolatedReleaseUsing(t, auth, actor, cookie, s, isolatedGrant{evaluator: evaluator, base: f.Grant, expected: snapshotPolicy}, s.unknown.Store, count, snapshot, beforeConcurrent)
}

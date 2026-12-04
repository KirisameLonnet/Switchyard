package etcd

import (
	"context"
	"errors"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

func TestRoutedStageWakeUsesExactKeysFromPendingWork(t *testing.T) {
	client := sandboxEtcd(t)
	store := Store{client: client}
	ctx := t.Context()
	const ready = "/test/work-a/ready/step-a"
	const observed = "/test/work-a/observations/step-a"
	initial, err := client.Get(ctx, ready)
	if err != nil {
		t.Fatal(err)
	}
	pending := RoutedScheduleObservation{StoreRevision: initial.Header.Revision, stageWakeKeys: []string{ready, observed, ready}}
	for _, unrelated := range []string{ready + "-different-step", "/test/work-b/observations/step-a"} {
		if _, err := client.Put(ctx, unrelated, "sample"); err != nil {
			t.Fatal(err)
		}
	}
	timer, stop := context.WithTimeout(ctx, 150*time.Millisecond)
	defer stop()
	if err := store.WaitRoutedStageProgress(timer, nil, pending); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("an unrelated write interrupted the fallback timer: %v", err)
	}
	if _, err := client.Txn(ctx).Then(clientv3.OpPut(observed, "new sample"), clientv3.OpPut(ready, "ready")).Commit(); err != nil {
		t.Fatal(err)
	}
	wakeup, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if err := store.WaitRoutedStageProgress(wakeup, nil, pending); err != nil {
		t.Fatalf("an exact signed observation key did not wake reconciliation: %v", err)
	}
}

func TestRouteStageWaitReservesNodeAcrossReplicasAndReleasesOnCancel(t *testing.T) {
	f := newInventoryAuthorityFixture(t)
	scope := f.scope.NodeRecoveryScope
	waitKey := f.root + "/runtime/route-stage-waiters/" + component(scope.TenantID) + "/" + component(scope.NodeID)
	wait, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	result := make(chan error, 1)
	go func() { result <- f.store.WaitRouteStagePermit(wait, scope, [2]string{}) }()
	for {
		state, err := f.primary.Get(wait, waitKey)
		if err != nil {
			t.Fatal(err)
		}
		if state.Count == 1 && state.Kvs[0].Lease != 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	replica := *f.store
	if err := replica.WaitRouteStagePermit(wait, scope, [2]string{}); !errors.Is(err, domain.ErrRouteStageWaitInUse) {
		t.Fatalf("second replica obtained a duplicate waiter: %v", err)
	}
	stop()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled wait failed: %v", err)
	}
	reservation, err := f.primary.Get(f.ctx, waitKey)
	if err != nil || reservation.Count != 0 {
		t.Fatalf("completed wait did not release its lease: %+v, %v", reservation, err)
	}
}

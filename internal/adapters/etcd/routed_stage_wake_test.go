package etcd

import (
	"context"
	"errors"
	"testing"
	"time"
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
	if _, err := client.Put(ctx, observed, "new sample"); err != nil {
		t.Fatal(err)
	}
	wakeup, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if err := store.WaitRoutedStageProgress(wakeup, nil, pending); err != nil {
		t.Fatalf("an exact signed observation key did not wake reconciliation: %v", err)
	}
}

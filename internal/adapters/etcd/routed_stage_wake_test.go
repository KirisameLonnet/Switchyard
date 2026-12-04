package etcd

import (
	"context"
	"errors"
	"strings"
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

func TestProtectPermitPutWakesWhenActivateCannotBeVerified(t *testing.T) {
	f := newInventoryAuthorityFixture(t)
	scope := f.scope.NodeRecoveryScope
	digest := strings.Repeat("a", 64)
	assignment := domain.RouteStageAssignment{
		Scope: scope, Platform: "opnsense", AuthorityID: f.head.AuthorityID, Epoch: f.head.Epoch,
		AuthorityGeneration: f.head.Generation, Fence: 1, ProjectedArtifactDigest: digest,
		Release: domain.RouteStageRelease{ResourceID: "policy", WorkID: "work-" + digest,
			Revision: 1, InputGeneration: 1, PlanHash: digest, ArtifactDigest: digest},
	}
	target := domain.RouteStageIdentity{Scope: scope, Platform: assignment.Platform, StepID: digest,
		Stage: domain.ProtectIngress, ProgramDigest: digest}
	assignmentKey := routeStageAssignmentKey(f.root, scope)
	if _, err := f.primary.Put(f.ctx, assignmentKey, "fixture assignment"); err != nil {
		t.Fatal(err)
	}
	snapshot, err := f.primary.Get(f.ctx, assignmentKey)
	if err != nil || len(snapshot.Kvs) != 1 {
		t.Fatalf("read assignment: %v", err)
	}
	now := time.Now().UTC()
	permit := domain.RouteStagePermit{SchemaVersion: domain.RouteStagePermitVersion, Assignment: assignment,
		Target: target, OperationID: "protect-observed", AttemptFence: 1, IssuedAt: now.Format(time.RFC3339Nano),
		ExpiresAt: now.Add(24 * time.Second).Format(time.RFC3339Nano)}
	record := routeStageRecord{Permit: permit, ReleaseRevision: 1, InputFence: digest, RequestedTTL: 24 * time.Second}
	permitKey := routeStagePermitKey(f.root, target)
	encoded := string(reverseDevicePolicyJSON(t, record))
	if _, err := f.primary.Put(f.ctx, permitKey, encoded); err != nil {
		t.Fatal(err)
	}
	wait, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	checked := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		result <- f.store.waitVerifiedRouteStagePermits(wait,
			routeStageWakeKey{key: assignmentKey, after: snapshot.Header.Revision}, snapshot.Kvs[0], assignment,
			[2]string{permit.OperationID, ""}, func(stage domain.NativeStage) (domain.RouteStageIdentity, error) {
				if stage == domain.ActivateIngress {
					close(checked)
					return domain.RouteStageIdentity{}, domain.ErrRouteStagePermit
				}
				return target, nil
			})
	}()
	select {
	case <-checked:
	case <-wait.Done():
		t.Fatal("activation was never checked")
	}
	timer := time.NewTimer(100 * time.Millisecond)
	defer timer.Stop()
	select {
	case err := <-result:
		t.Fatalf("the unverified activation or already seen Protect ended the wait: %v", err)
	case <-timer.C:
	}
	permit.OperationID = "protect-new"
	permit.AttemptFence++
	record.Permit = permit
	if _, err := f.primary.Put(f.ctx, permitKey, string(reverseDevicePolicyJSON(t, record))); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatalf("new Protect did not wake the wait: %v", err)
	}
}

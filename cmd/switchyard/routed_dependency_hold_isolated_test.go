//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"net/http"
	"os"
	"syscall"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

func serveTestRoutedDependencyHold(t *testing.T, ctx context.Context, store *clientv3.Client, browser *http.Client,
	work *v1.GetCommitWorkResponse, keys [2]string, intent *os.Process, afterHold func(),
) {
	t.Helper()
	original := latestAutomaticRoutedReceipts(t, ctx, store, keys, 1)
	if intent == nil || intent.Signal(syscall.SIGSTOP) != nil {
		t.Fatal("the disposable etcd could not be suspended")
	}
	defer intent.Signal(syscall.SIGCONT)
	read, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	_, unavailable := store.Get(read, keys[0]+"/routed-current")
	cancel()
	if unavailable == nil {
		t.Fatal("the authority remained readable after suspension")
	}
	writeServeTestFile(t, "/tmp/routed-preflight-hold-offline", []byte("ready\n"))
	waitRoutedPreflight(t, ctx, "hold-offline-forwarded")
	if err := intent.Signal(syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}
	writeServeTestFile(t, "/tmp/routed-preflight-hold-conflict", []byte("ready\n"))
	waitRoutedPreflight(t, ctx, "hold-disrupted")
	waitRoutedPreflight(t, ctx, "hold-acknowledged")
	readGates := func(up, down int) {
		t.Helper()
		gates, err := store.Txn(ctx).Then(clientv3.OpGet(keys[0]+"/routed-ready"), clientv3.OpGet(keys[1]+"/routed-ready")).Commit()
		if err != nil || len(gates.Responses) != 2 || len(gates.Responses[0].GetResponseRange().Kvs) != up || len(gates.Responses[1].GetResponseRange().Kvs) != down {
			t.Fatalf("unexpected readiness while recovering original target: %v", err)
		}
	}
	readWork := func(want v1.RoutedInstallationPhase) []*v1.RoutedNodeInstallation {
		t.Helper()
		path := "/v1/commit-work?tenantId=" + work.TenantId + "&resourceId=" + work.ResourceId + "&workId=" + work.WorkId
		code, raw := serveTestRequest(t, ctx, browser, http.MethodGet, path, nil, false)
		var got v1.GetCommitWorkResponse
		if code != http.StatusOK || protojson.Unmarshal(raw, &got) != nil || got.GetRoutedInstallation().GetPhase() != want ||
			len(got.GetRoutedInstallation().GetNodes()) != 2 {
			t.Fatalf("official Work did not expose the native hold: %d %s", code, raw)
		}
		return got.RoutedInstallation.Nodes
	}
	readGates(0, 0)
	held := readWork(v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFLICTED)
	if held[0].ConflictReason != domain.RoutedConflictDependency || held[1].ConflictReason != domain.RoutedConflictOwnedChain ||
		held[0].ConfirmedRevision != 1 || held[1].ConfirmedRevision != 1 {
		t.Fatal("Work did not preserve the prior installation and distinguish the cause from the upstream protection")
	}
	if afterHold != nil {
		afterHold()
		return
	}
	writeServeTestFile(t, "/tmp/routed-preflight-hold-repair", []byte("ready\n"))
	waitServeTestWithin(t, ctx, nil, 44*time.Second, "the real restored guard crash marker", func() bool {
		_, err := os.Stat("/tmp/routed-preflight-hold-restore-disrupted")
		return err == nil
	})
	readGates(0, 1)
	writeServeTestFile(t, "/tmp/routed-preflight-hold-restore-resume", []byte("ready\n"))
	waitRoutedPreflight(t, ctx, "hold-restore-complete")
	readGates(1, 1)
	readWork(v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED)
	updated := latestAutomaticRoutedReceipts(t, ctx, store, keys, 1)
	for i, row := range updated {
		if row.Installation.Permit.NodeFence != original[i].Installation.Permit.NodeFence+1 || row.Installation.Permit.PlanHash != work.PlanHash {
			t.Fatal("the actual receipts did not re-confirm the same immutable target with fresh fences")
		}
	}
	t.Log("actual etcd loss preserved the last confirmed traffic; a signed downstream conflict blocked already-active upstream traffic, and crashes after both native guard writes recovered to fresh exact receipts")
}

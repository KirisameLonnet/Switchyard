//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"syscall"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/domain"
)

func serveTestAutomaticRoutedDrift(t *testing.T, ctx context.Context, dir string, config serveConfig, store *clientv3.Client,
	first, second *http.Client, inputs domain.CompilationInputs, policy []byte, nodeKeys [2]string, intent *os.Process,
) {
	t.Helper()
	initial := latestAutomaticRoutedReceipts(t, ctx, store, nodeKeys, 1)
	if intent == nil || intent.Signal(syscall.SIGSTOP) != nil {
		t.Fatal("could not suspend the actual isolated intent member")
	}
	defer intent.Signal(syscall.SIGCONT)
	read, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	_, unreachable := store.Get(read, nodeKeys[0]+"/routed-current")
	cancel()
	if unreachable == nil {
		t.Fatal("suspending the actual intent member did not close the read path")
	}
	writeServeTestFile(t, "/tmp/routed-preflight-drift-offline", []byte("ready\n"))
	waitRoutedPreflight(t, ctx, "drift-observed-offline")
	if err := intent.Signal(syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}
	writeServeTestFile(t, "/tmp/routed-preflight-drift-online", []byte("ready\n"))

	inputs = prepareAutomaticRoutedInputs(t, inputs, initial)
	registerServeCompilationInputs(t, ctx, dir, config, inputs)
	next := publishRoutedVersion(t, ctx, first, second, inputs, policy, initial[0].Installation.Permit, "automatic-after-external-edit")
	waitRoutedPreflight(t, ctx, "drift-downstream-only")
	var assignment etcd.RoutedAssignment
	waitServeTestWithin(t, ctx, nil, 8*time.Second, "the waiting upstream revised permit", func() bool {
		raw, err := store.Get(ctx, nodeKeys[0]+"/routed-current")
		return err == nil && len(raw.Kvs) == 1 && json.Unmarshal(raw.Kvs[0].Value, &assignment) == nil &&
			assignment.Permit.TargetRevision == 2
	})
	path := "/v1/commit-work?tenantId=" + next.TenantID + "&resourceId=" + next.ReleaseResourceID + "&workId=" + next.ReleaseWorkID
	code, raw := serveTestRequest(t, ctx, second, http.MethodGet, path, nil, false)
	var work v1.GetCommitWorkResponse
	conflicted := v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFLICTED
	if code != http.StatusOK || protojson.Unmarshal(raw, &work) != nil || work.GetRoutedInstallation().GetPhase() != conflicted ||
		len(work.GetRoutedInstallation().GetNodes()) != 2 || work.RoutedInstallation.Nodes[0].ConfirmedRevision != 1 ||
		work.RoutedInstallation.Nodes[1].ConfirmedRevision != 2 {
		t.Fatalf("the upstream conflict blocked the healthy scope or falsely confirmed the new version: %d %s", code, raw)
	}
	var watch nodeRoutedWatchConfig
	if !readRoutedWatchConfig("/tmp/switchyard-auto-first/watch.json", &watch) {
		t.Fatal("could not read the actual upstream watcher configuration")
	}
	p := assignment.Permit
	writeServeTestJSON(t, "/tmp/switchyard-auto-first/apply-after-drift.json", nodeRoutedPreparationConfig{
		RoutedExecutor: watch.RoutedExecutor,
		nodeRoutedPlanConfig: nodeRoutedPlanConfig{Authority: watch.Authority,
			Request: etcd.RoutedPlanRequest{TenantID: p.TenantID, NodeID: p.NodeID, NamespaceID: p.NamespaceID, OperationID: p.OperationID,
				ScopedOperation: p.ScopedOperation, NodeFence: p.NodeFence, ExpectedCurrentRevision: p.ExpectedCurrentRevision, Leases: p.Leases}},
	})
	writeServeTestFile(t, "/tmp/routed-preflight-drift-new-permit", []byte("ready\n"))
	waitRoutedPreflight(t, ctx, "drift-cleared")
	confirmed := latestAutomaticRoutedReceipts(t, ctx, store, nodeKeys, 2)
	assertAutomaticRoutedVersion(t, ctx, store, second, nodeKeys, next, initial, confirmed)
	t.Log("the local watcher detected external conflict with actual etcd suspended; the healthy downstream scope confirmed the next version while the conflicted upstream remained held until an exact repair")
}

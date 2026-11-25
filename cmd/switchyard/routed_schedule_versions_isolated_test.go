//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/domain"
)

func serveTestAutomaticRoutedVersions(t *testing.T, ctx context.Context, dir string, config serveConfig, store *clientv3.Client,
	first, second *http.Client, inputs domain.CompilationInputs, policy []byte, nodeKeys [2]string, readers [2]blockAuthorityConfig,
) {
	t.Helper()
	const oldDestination, newDestination = "2001:db8:80::1", "2001:db8:80::2"
	replace := func(raw []byte) []byte { return bytes.ReplaceAll(raw, []byte(oldDestination), []byte(newDestination)) }
	oldInventory := inputs.Inventory
	initial := latestAutomaticRoutedReceipts(t, ctx, store, nodeKeys, 1)
	inputs = prepareAutomaticRoutedInputs(t, inputs, initial)
	inputs.Inventory.Content = replace(inputs.Inventory.Content)
	inputs.Inventory.Digest = serveTestDigest(inputs.Inventory.Content)
	registerServeCompilationInputs(t, ctx, dir, config, inputs)
	upgrade := publishRoutedVersion(t, ctx, first, second, inputs, replace(policy), initial[0].Installation.Permit, "automatic-upgrade")
	waitRoutedPreflight(t, ctx, "auto-version-two")
	updated := latestAutomaticRoutedReceipts(t, ctx, store, nodeKeys, 2)
	assertAutomaticRoutedVersion(t, ctx, store, second, nodeKeys, upgrade, initial, updated)
	assertOldAutomaticRoutedPermit(t, ctx, config.ETCD.Root, readers[0], initial[0].Installation.Permit)

	inputs = prepareAutomaticRoutedInputs(t, inputs, updated)
	inputs.Inventory = oldInventory
	registerServeCompilationInputs(t, ctx, dir, config, inputs)
	rollback := publishRoutedVersion(t, ctx, first, second, inputs, policy, updated[0].Installation.Permit, "automatic-rollback")
	waitRoutedPreflight(t, ctx, "auto-version-three")
	rolledBack := latestAutomaticRoutedReceipts(t, ctx, store, nodeKeys, 3)
	assertAutomaticRoutedVersion(t, ctx, store, second, nodeKeys, rollback, updated, rolledBack)
	assertOldAutomaticRoutedPermit(t, ctx, config.ETCD.Root, readers[1], updated[1].Installation.Permit)
	t.Log("actual serve and both long-running nodes advanced two ordered versions and rollback; old scoped permits were refused and Work followed signed node watermarks")
}

func latestAutomaticRoutedReceipts(t *testing.T, ctx context.Context, store *clientv3.Client, keys [2]string, revision uint64) [2]domain.SignedRoutedInstallation {
	t.Helper()
	var result [2]domain.SignedRoutedInstallation
	read, err := store.Txn(ctx).Then(clientv3.OpGet(keys[0]+"/routed-confirmed"), clientv3.OpGet(keys[1]+"/routed-confirmed")).Commit()
	if err != nil || len(read.Responses) != len(result) {
		t.Fatalf("could not inspect both actual routed watermarks: %v", err)
	}
	for i, row := range read.Responses {
		kv := row.GetResponseRange().Kvs
		if len(kv) != 1 || json.Unmarshal(kv[0].Value, &result[i]) != nil ||
			result[i].Installation.Permit.TargetRevision != revision || !result[i].Installation.Permit.ScopedOperation {
			t.Fatalf("node %d did not record the actual scoped version %d", i, revision)
		}
	}
	return result
}

func prepareAutomaticRoutedInputs(t *testing.T, inputs domain.CompilationInputs, receipts [2]domain.SignedRoutedInstallation) domain.CompilationInputs {
	t.Helper()
	var capabilities map[string]any
	if json.Unmarshal(inputs.Capabilities.Content, &capabilities) != nil {
		t.Fatal("could not read frozen native capabilities")
	}
	for i, row := range capabilities["nodes"].([]any) {
		node := row.(map[string]any)
		readback := receipts[i].Installation
		if node["nodeId"] != readback.Permit.NodeID || node["namespaceId"] != readback.Permit.NamespaceID {
			t.Fatal("readback did not bind the exact capability scope")
		}
		node["forwarding"].(map[string]any)["baseDigest"] = readback.GuardDigest
		node["prerouting"].(map[string]any)["baseDigest"] = readback.ClassifierDigest
	}
	inputs.Capabilities.Content = []byte(testJSON(t, capabilities))
	inputs.Capabilities.Digest = serveTestDigest(inputs.Capabilities.Content)
	inputs.Generation++
	return inputs
}

func assertAutomaticRoutedVersion(t *testing.T, ctx context.Context, store *clientv3.Client, browser *http.Client,
	keys [2]string, work domain.RoutedPlanPermit, old, current [2]domain.SignedRoutedInstallation,
) {
	t.Helper()
	var issued, ready [2]int64
	for i, proof := range current {
		p := proof.Installation.Permit
		previous := old[i].Installation.Permit
		if p.NodeFence != previous.NodeFence+1 || p.ExpectedCurrentRevision != previous.TargetRevision || p.ReleaseWorkID != work.ReleaseWorkID ||
			p.PlanHash != work.PlanHash || p.ArtifactDigest != work.ArtifactDigest || p.InputGeneration != work.InputGeneration {
			t.Fatalf("node %d did not advance the expected signed target", i)
		}
		prefix := keys[i] + "/routed-operations/"
		rows, err := store.Txn(ctx).Then(clientv3.OpGet(prefix, clientv3.WithPrefix()), clientv3.OpGet(keys[i]+"/routed-ready")).Commit()
		if err != nil || len(rows.Responses[0].GetResponseRange().Kvs) != int(work.TargetRevision) || len(rows.Responses[1].GetResponseRange().Kvs) != 1 {
			t.Fatalf("automatic version %d lost or duplicated scope %d history: %v", work.TargetRevision, i, err)
		}
		for _, candidate := range rows.Responses[0].GetResponseRange().Kvs {
			var op etcd.RoutedAssignment
			if json.Unmarshal(candidate.Value, &op) == nil && op.Permit.OperationID == p.OperationID {
				issued[i] = candidate.CreateRevision
			}
		}
		ready[i] = rows.Responses[1].GetResponseRange().Kvs[0].ModRevision
	}
	if !(issued[1] > 0 && issued[1] < ready[1] && ready[1] < issued[0] && issued[0] < ready[0]) {
		t.Fatalf("automatic revision %d installed outside downstream-first order: issue %v, receipt %v", work.TargetRevision, issued, ready)
	}
	query := "/v1/commit-work?tenantId=" + work.TenantID + "&resourceId=" + work.ReleaseResourceID + "&workId="
	for i, id := range []string{old[0].Installation.Permit.ReleaseWorkID, work.ReleaseWorkID} {
		code, raw := serveTestRequest(t, ctx, browser, http.MethodGet, query+id, nil, false)
		var observed v1.GetCommitWorkResponse
		want := v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_SUPERSEDED
		if i == 1 {
			want = v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED
		}
		if code != http.StatusOK || protojson.Unmarshal(raw, &observed) != nil || observed.GetRoutedInstallation().GetPhase() != want ||
			observed.GetRoutedInstallation().GetDesiredRevision() != work.TargetRevision || len(observed.GetRoutedInstallation().GetNodes()) != 2 {
			t.Fatalf("Work did not reflect automatic revision %d: %d %s", work.TargetRevision, code, raw)
		}
		for _, node := range observed.GetRoutedInstallation().GetNodes() {
			if node.ConfirmedRevision != work.TargetRevision || len(node.ObservedDigest) != 64 {
				t.Fatalf("Work did not expose both native confirmed versions at %d", work.TargetRevision)
			}
		}
	}
}

func assertOldAutomaticRoutedPermit(t *testing.T, ctx context.Context, root string, config blockAuthorityConfig, old domain.RoutedPlanPermit) {
	t.Helper()
	authority, client, close, err := openActiveNodeAuthority(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer close()
	request := etcd.RoutedPlanRequest{TenantID: old.TenantID, NodeID: old.NodeID, NamespaceID: old.NamespaceID, OperationID: old.OperationID,
		ScopedOperation: old.ScopedOperation, NodeFence: old.NodeFence, ExpectedCurrentRevision: old.ExpectedCurrentRevision, Leases: old.Leases}
	if _, err := authority.ReadRoutedPlan(ctx, client, root, request); !errors.Is(err, etcd.ErrRoutedPermit) {
		t.Fatalf("read-only node could still execute the superseded permit: %v", err)
	}
}

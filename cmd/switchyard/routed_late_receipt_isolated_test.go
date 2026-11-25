//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"reflect"
	"testing"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

func serveTestRoutedLateReceipt(t *testing.T, ctx context.Context, dir string, config serveConfig, store *clientv3.Client,
	first, peer *http.Client, inputs domain.CompilationInputs, policy []byte, keys [2]string, reader blockAuthorityConfig, old domain.RoutedPlanPermit,
) {
	t.Helper()
	waitRoutedPreflight(t, ctx, "late-disconnected")
	proof := readServeTestRoutedReceipt(t, "/tmp/routed-late-first.json", 1)
	if !reflect.DeepEqual(proof.Installation.Permit, old) {
		t.Fatal("the isolated node did not seal a receipt for its original automatic assignment")
	}
	oldReceipt := keys[1] + "/routed-receipts/" + base64.RawURLEncoding.EncodeToString([]byte(old.OperationID))
	readMissing := func(names ...string) {
		t.Helper()
		for _, name := range names {
			out, err := store.Get(ctx, name)
			if err != nil || len(out.Kvs) != 0 {
				t.Fatalf("unexpected durable state for %s: %v", name, err)
			}
		}
	}
	readMissing(oldReceipt, keys[1]+"/routed-ready", keys[1]+"/routed-confirmed", keys[0]+"/routed-current")

	// The downstream node installed revision one. The upstream retains
	// the original frozen base because it has never received any permit.
	var caps map[string]any
	if err := json.Unmarshal(inputs.Capabilities.Content, &caps); err != nil {
		t.Fatal(err)
	}
	down := caps["nodes"].([]any)[1].(map[string]any)
	if down["nodeId"] != old.NodeID || down["namespaceId"] != old.NamespaceID {
		t.Fatal("the late receipt did not bind the expected downstream capability scope")
	}
	down["forwarding"].(map[string]any)["baseDigest"] = proof.Installation.GuardDigest
	down["prerouting"].(map[string]any)["baseDigest"] = proof.Installation.ClassifierDigest
	inputs.Capabilities.Content = []byte(testJSON(t, caps))
	inputs.Capabilities.Digest = serveTestDigest(inputs.Capabilities.Content)
	inputs.Generation++
	change := func(raw []byte) []byte {
		return bytes.ReplaceAll(raw, []byte("2001:db8:80::1"), []byte("2001:db8:80::2"))
	}
	inputs.Inventory.Content = change(inputs.Inventory.Content)
	inputs.Inventory.Digest = serveTestDigest(inputs.Inventory.Content)
	registerServeCompilationInputs(t, ctx, dir, config, inputs)
	next := publishRoutedVersion(t, ctx, first, peer, inputs, change(policy), old, "late-first-receipt-upgrade")
	assertOldAutomaticRoutedPermit(t, ctx, config.ETCD.Root, reader, old)
	readMissing(oldReceipt, keys[1]+"/routed-ready", keys[1]+"/routed-confirmed", keys[0]+"/routed-current")
	workPath := "/v1/commit-work?tenantId=" + old.TenantID + "&resourceId=" + old.ReleaseResourceID + "&workId="
	checkWork := func(id string, phase v1.RoutedInstallationPhase) {
		t.Helper()
		code, raw := serveTestRequest(t, ctx, peer, http.MethodGet, workPath+id, nil, false)
		var response v1.GetCommitWorkResponse
		if code != http.StatusOK || protojson.Unmarshal(raw, &response) != nil || response.GetRoutedInstallation().GetPhase() != phase {
			t.Fatalf("unexpected Work after supersession: %d %s", code, raw)
		}
	}
	checkWork(old.ReleaseWorkID, v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_SUPERSEDED)
	checkWork(next.ReleaseWorkID, v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_AWAITING_CONFIRMATION)

	writeServeTestFile(t, "/tmp/routed-late-replay", []byte("ready\n"))
	waitRoutedPreflight(t, ctx, "late-forwarded")
	late, err := store.Get(ctx, oldReceipt)
	canonical, encodeErr := json.Marshal(proof)
	if err != nil || encodeErr != nil || len(late.Kvs) != 1 || !bytes.Equal(late.Kvs[0].Value, canonical) ||
		late.Kvs[0].Version != 1 || late.Kvs[0].CreateRevision != late.Kvs[0].ModRevision {
		t.Fatalf("the restarted node did not publish the exact first receipt: %v", err)
	}
	at := clientv3.WithRev(late.Kvs[0].ModRevision)
	gates, err := store.Txn(ctx).Then(clientv3.OpGet(keys[0]+"/routed-current", at),
		clientv3.OpGet(keys[1]+"/routed-ready", at), clientv3.OpGet(keys[1]+"/routed-confirmed", at)).Commit()
	if err != nil || len(gates.Responses[0].GetResponseRange().Kvs) != 0 || len(gates.Responses[1].GetResponseRange().Kvs) != 0 {
		t.Fatalf("the historical receipt unlocked a live dependency: %v", err)
	}
	watermark := gates.Responses[2].GetResponseRange().Kvs
	if len(watermark) != 1 || watermark[0].ModRevision != late.Kvs[0].ModRevision || !bytes.Equal(watermark[0].Value, canonical) {
		t.Fatal("historical predecessor was not recorded atomically with its immutable receipt")
	}
	current := latestAutomaticRoutedReceipts(t, ctx, store, keys, 2)
	for i, signed := range current {
		p := signed.Installation.Permit
		if p.ReleaseWorkID != next.ReleaseWorkID || p.PlanHash != next.PlanHash ||
			p.NodeFence != uint64(i+1) || p.ExpectedCurrentRevision != uint64(i) {
			t.Fatalf("node %d did not advance from its verified native predecessor", i)
		}
	}
	checkWork(next.ReleaseWorkID, v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED)
	t.Log("after SIGKILL and publication of a newer target, the official watch recovered its exact first native receipt without offering dependency readiness; both nodes then confirmed the new plan")
}

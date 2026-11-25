//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/domain"
)

func serveTestRoutedHeldUpgrade(t *testing.T, ctx context.Context, dir string, config serveConfig, store *clientv3.Client,
	first, second *http.Client, inputs domain.CompilationInputs, policy []byte, keys [2]string, readers [2]blockAuthorityConfig,
	duringRestore bool,
) {
	t.Helper()
	initial := latestAutomaticRoutedReceipts(t, ctx, store, keys, 1)
	read := func(scope int) (domain.RoutedPlanPermit, int64) {
		t.Helper()
		raw, err := store.Get(ctx, keys[scope]+"/routed-current")
		var assignment etcd.RoutedAssignment
		if err != nil || len(raw.Kvs) != 1 || json.Unmarshal(raw.Kvs[0].Value, &assignment) != nil {
			t.Fatalf("could not read actual scope %d permit: %v", scope, err)
		}
		return assignment.Permit, raw.Kvs[0].ModRevision
	}
	pendingScope := 1
	wantUpperFence := uint64(2)
	if duringRestore {
		pendingScope = 0
		wantUpperFence = 3
		writeServeTestFile(t, "/tmp/routed-preflight-hold-repair", []byte("ready\n"))
		waitServeTestWithin(t, ctx, nil, 42*time.Second, "physically reopened upstream guard with no durable confirmation", func() bool {
			_, err := os.Stat("/tmp/routed-preflight-hold-restore-disrupted")
			return err == nil
		})
	}
	var waiting domain.RoutedPlanPermit
	waitServeTestWithin(t, ctx, nil, 26*time.Second, "old unconfirmed renewal", func() bool {
		waiting, _ = read(pendingScope)
		return waiting.TargetRevision == 1 && waiting.NodeFence == 2
	})
	still := latestAutomaticRoutedReceipts(t, ctx, store, keys, 1)
	if still[pendingScope].Installation.Permit.NodeFence != 1 || !initial[pendingScope].Installation.Permit.MatchesRenewal(waiting) {
		t.Fatal("the pending renewal was counted as a real installation or changed the target")
	}
	edit := func(raw []byte) []byte {
		return bytes.ReplaceAll(raw, []byte("2001:db8:80::1"), []byte("2001:db8:80::2"))
	}
	inputs = prepareAutomaticRoutedInputs(t, inputs, initial)
	inputs.Inventory.Content = edit(inputs.Inventory.Content)
	inputs.Inventory.Digest = serveTestDigest(inputs.Inventory.Content)
	registerServeCompilationInputs(t, ctx, dir, config, inputs)
	next := publishRoutedVersion(t, ctx, first, second, inputs, edit(policy), initial[0].Installation.Permit, "advance-held-target")
	var issuedDown int64
	waitServeTestWithin(t, ctx, nil, 12*time.Second, "new downstream permit built on the prior confirmed version", func() bool {
		permit, rev := read(1)
		if permit.TargetRevision != 2 {
			return false
		}
		if permit.NodeFence != 3 || permit.ExpectedCurrentRevision != 1 || permit.ReleaseWorkID != next.ReleaseWorkID {
			t.Fatal("the newer downstream permit did not skip the old pending fence with its real baseline")
		}
		issuedDown = rev
		return true
	})
	old := keys[pendingScope] + "/routed-receipts/" + base64.RawURLEncoding.EncodeToString([]byte(waiting.OperationID))
	if out, err := store.Get(ctx, old); err != nil || len(out.Kvs) != 0 {
		t.Fatal("the replaced old renewal acquired a confirmation")
	}
	if permit, _ := read(0); !duringRestore && permit.TargetRevision != 1 {
		t.Fatal("the upstream permit was issued ahead of the new downstream confirmation")
	}
	writeServeTestFile(t, "/tmp/routed-preflight-held-upgrade-repair", []byte("ready\n"))
	waitRoutedPreflight(t, ctx, "held-upgrade-disrupted")
	upper, issuedUp := read(0)
	if upper.TargetRevision != 2 || upper.NodeFence != wantUpperFence || upper.ExpectedCurrentRevision != 1 {
		t.Fatal("the upstream did not retain its verified original baseline")
	}
	gates, err := store.Txn(ctx).Then(clientv3.OpGet(keys[0]+"/routed-ready"), clientv3.OpGet(keys[1]+"/routed-ready")).Commit()
	if err != nil || len(gates.Responses[0].GetResponseRange().Kvs) != 0 || len(gates.Responses[1].GetResponseRange().Kvs) != 1 {
		t.Fatalf("guard cut incorrectly confirmed the upstream or failed to confirm the downstream: %v", err)
	}
	readyDown := gates.Responses[1].GetResponseRange().Kvs[0].ModRevision
	if !(issuedDown < readyDown && readyDown < issuedUp) {
		t.Fatal("actual conflict-upgrade operations did not execute downstream first")
	}
	assertOldAutomaticRoutedPermit(t, ctx, config.ETCD.Root, readers[pendingScope], waiting)
	writeServeTestFile(t, "/tmp/routed-preflight-held-upgrade-resume", []byte("ready\n"))
	waitRoutedPreflight(t, ctx, "held-upgrade-installed")
	updated := latestAutomaticRoutedReceipts(t, ctx, store, keys, 2)
	for i, receipt := range updated {
		p := receipt.Installation.Permit
		wantFence := [2]uint64{wantUpperFence, 3}[i]
		if p.ReleaseWorkID != next.ReleaseWorkID || p.PlanHash != next.PlanHash || p.ExpectedCurrentRevision != 1 || p.NodeFence != wantFence {
			t.Fatal("a fresh native receipt did not match the new target and original baseline")
		}
	}
	query := "/v1/commit-work?tenantId=" + next.TenantID + "&resourceId=" + next.ReleaseResourceID + "&workId="
	for workID, want := range map[string]v1.RoutedInstallationPhase{
		next.ReleaseWorkID:                           v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED,
		initial[0].Installation.Permit.ReleaseWorkID: v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_SUPERSEDED,
	} {
		code, raw := serveTestRequest(t, ctx, second, http.MethodGet, query+workID, nil, false)
		var result v1.GetCommitWorkResponse
		if code != http.StatusOK || protojson.Unmarshal(raw, &result) != nil || result.GetRoutedInstallation().GetPhase() != want {
			t.Fatalf("the formal Work history did not distinguish current and superseded releases: %d %s", code, raw)
		}
	}
	if duringRestore {
		t.Log("a newer release superseded an upstream restore killed after the real guard reopened; recovery closed it again before switching the classifier and issuing fresh signed proof")
	} else {
		t.Log("a new release superseded a genuine unconfirmed same-target renewal; the original held upper scope stayed closed across SIGKILL until downstream-first native confirmation of the newer route")
	}
}

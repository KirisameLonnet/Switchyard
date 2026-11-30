//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

func verifyMixedConfirmedNativeDrift(t *testing.T, ctx context.Context, config serveConfig, intent *clientv3.Client,
	first, second *http.Client, key ed25519.PublicKey, query string, release domain.RouteStageRelease,
	permit domain.RouteStagePermit, receiptRevision int64, nodes mixedStageNodeClients,
	dir string, replicas routedSchedulingReplicas, reverse bool,
) {
	t.Helper()
	faultScope, guardScope := mixedPFScope, mixedLinuxScope
	faultReason, platform := domain.OPNsenseConflictGateway, "PF"
	if reverse {
		faultScope, guardScope = mixedLinuxScope, mixedPFScope
		faultReason, platform = domain.RoutedConflictOwnedChain, "Linux"
	}
	confirmed := v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED
	conflicted := v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFLICTED
	waitWork := func(phase v1.RoutedInstallationPhase, reason string, linuxPhase v1.RoutedInstallationPhase) {
		t.Helper()
		for _, replica := range []*http.Client{first, second} {
			waitServeTestWithin(t, ctx, nil, 30*time.Second, "verified mixed Work conflict state", func() bool {
				code, raw := serveTestRequest(t, ctx, replica, http.MethodGet, "/v1/commit-work"+query, nil, false)
				var result v1.GetCommitWorkResponse
				if code != http.StatusOK || protojson.Unmarshal(raw, &result) != nil ||
					result.GetWorkId() != release.WorkID || result.GetPlanHash() != release.PlanHash {
					return false
				}
				installation := result.GetRoutedInstallation()
				nodes := installation.GetNodes()
				if len(nodes) != 2 {
					return false
				}
				for _, node := range nodes {
					if node.GetConfirmedRevision() != release.Revision {
						return false
					}
					if node.GetNodeId() == faultScope.NodeID {
						if node.GetPhase() != phase || node.GetConflictReason() != reason {
							return false
						}
					} else if node.GetNodeId() != guardScope.NodeID || (linuxPhase != 0 && node.GetPhase() != linuxPhase) {
						return false
					}
				}
				return true
			})
		}
	}
	waitMarker := func(marker string) {
		t.Helper()
		waitServeTestWithin(t, ctx, nil, 30*time.Second, marker, func() bool {
			_, err := os.Stat("/tmp/" + marker)
			return err == nil
		})
	}
	encode := base64.RawURLEncoding.EncodeToString
	root := mixedStagePrefix(config.ETCD.Root, faultScope)
	linuxRoot := mixedStagePrefix(config.ETCD.Root, guardScope)
	local, err := intent.Get(ctx, linuxRoot+"activated")
	if err != nil || len(local.Kvs) != 1 {
		t.Fatalf("missing original Linux activation: %v", err)
	}
	linuxProof := local.Kvs[0].Value
	var linuxActivation domain.SignedRouteStageReceipt
	if json.Unmarshal(linuxProof, &linuxActivation) != nil {
		t.Fatal("invalid Linux activation")
	}
	for _, listener := range nodes.authorized[guardScope] {
		if _, err := listener.PrepareRouteStageGuardChange(ctx, &v1.PrepareRouteStageGuardChangeRequest{SignedReceipt: linuxProof, Action: "protect"}); status.Code(err) != codes.NotFound {
			t.Fatalf("absence of a signed dependency conflict authorized protection: %v", err)
		}
	}
	for _, listener := range nodes.authorized[faultScope] {
		if _, err := listener.PrepareRouteStageGuardChange(ctx, &v1.PrepareRouteStageGuardChangeRequest{SignedReceipt: linuxProof, Action: "protect"}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("foreign node prepared a Linux guard change: %v", err)
		}
	}
	for _, process := range replicas.processes {
		if err := process.Kill(); err != nil {
			t.Fatal(err)
		}
	}
	for _, process := range replicas.processes {
		select {
		case <-process.done:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	for _, address := range []string{pfReceiptFirst, pfReceiptSecond} {
		if connection, err := net.DialTimeout("tcp", address, 200*time.Millisecond); err == nil {
			connection.Close()
			t.Fatalf("Work listener remained reachable: %s", address)
		}
	}
	writeServeTestFile(t, "/tmp/mixed-authority-offline", []byte("offline\n"))
	waitServeTestWithin(t, ctx, nil, 40*time.Second, "unknown communication left native state unchanged", func() bool {
		_, err := os.Stat("/tmp/mixed-authority-offline-checked")
		return err == nil
	})
	for i, replica := range replicas.configs {
		startServeTestReplica(t, ctx, dir, replica, replicas.addresses[i])
	}
	writeServeTestFile(t, "/tmp/mixed-authority-outage-complete", []byte("online\n"))
	step := encode([]byte(permit.Target.StepID))
	conflictKey, sampleKey := root+"conflicts/"+step, root+"observations/"+step
	waitMarker("mixed-confirmed-gateway-edited")
	waitWork(conflicted, faultReason, 0)

	view, err := intent.Txn(ctx).Then(clientv3.OpGet(root+"activated"), clientv3.OpGet(root+"ready/"+step),
		clientv3.OpGet(conflictKey), clientv3.OpGet(sampleKey)).Commit()
	if err != nil || len(view.Responses) != 4 {
		t.Fatalf("could not inspect the native PF conflict transaction: %v", err)
	}
	watermark := view.Responses[0].GetResponseRange().Kvs
	ready := view.Responses[1].GetResponseRange().Kvs
	event := view.Responses[2].GetResponseRange().Kvs
	var original domain.SignedRouteStageReceipt
	var drift domain.SignedRouteStageConflict
	signer := domain.NodeRecoverySigner{Scope: faultScope, PublicKey: encode(key)}
	if len(watermark) != 1 || len(ready) != 1 || len(event) != 1 || view.Responses[3].GetResponseRange().Count != 0 ||
		watermark[0].ModRevision != receiptRevision || ready[0].ModRevision != receiptRevision || event[0].ModRevision <= receiptRevision ||
		json.Unmarshal(watermark[0].Value, &original) != nil || original.Verify(permit, signer) != nil ||
		json.Unmarshal(event[0].Value, &drift) != nil || drift.Verify(signer) != nil || !drift.Observation.Matches(original) {
		t.Fatal("the real PF conflict must replace freshness without changing the immutable activation")
	}
	historyKey := conflictKey + "/history/" + serveTestDigest(event[0].Value)
	lookup, err := intent.Get(ctx, historyKey)
	if err != nil || len(lookup.Kvs) != 1 || lookup.Kvs[0].Version != 1 || lookup.Kvs[0].ModRevision != event[0].ModRevision {
		t.Fatalf("missing immutable conflict history from the same transaction: %v", err)
	}
	request := &v1.RecordRouteStageConflictRequest{SignedConflict: event[0].Value}
	for _, listener := range nodes.authorized[guardScope] {
		if _, err := listener.RecordRouteStageConflict(ctx, request); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("foreign scope submitted the observed PF conflict: %v", err)
		}
	}
	t.Logf("both formal Work replicas showed signed %s conflict at revision %d with original activation %d: %s",
		platform, event[0].ModRevision, receiptRevision, event[0].Value)
	writeServeTestFile(t, "/tmp/mixed-confirmed-conflict-checked", []byte("checked\n"))
	waitWork(conflicted, faultReason, conflicted)
	issued, err := intent.Get(ctx, linuxRoot+"guard-change")
	var protection domain.RouteStageGuardChange
	if err != nil || len(issued.Kvs) != 1 || json.Unmarshal(issued.Kvs[0].Value, &protection) != nil ||
		!protection.Valid() || protection.Action != "protect" || !protection.Matches(linuxActivation) {
		t.Fatalf("missing fenced protection authorization: %v", err)
	}
	for _, listener := range nodes.authorized[guardScope] {
		if _, err := listener.PrepareRouteStageGuardChange(ctx, &v1.PrepareRouteStageGuardChangeRequest{SignedReceipt: linuxProof, Action: "resume"}); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("resume was admitted while the signed downstream conflict was active: %v", err)
		}
	}
	writeServeTestFile(t, "/tmp/mixed-upstream-held", []byte("checked\n"))
	waitMarker("mixed-confirmed-gateway-restored")
	waitWork(confirmed, "", conflicted)
	writeServeTestFile(t, "/tmp/mixed-pf-recovered", []byte("checked\n"))
	for _, listener := range nodes.authorized[faultScope] {
		if _, err := listener.RecordRouteStageConflict(ctx, request); err != nil {
			t.Fatalf("exact historical conflict replay was not acknowledged: %v", err)
		}
	}
	view, err = intent.Txn(ctx).Then(clientv3.OpGet(root+"activated"), clientv3.OpGet(conflictKey),
		clientv3.OpGet(historyKey), clientv3.OpGet(sampleKey)).Commit()
	if err != nil || len(view.Responses) != 4 {
		t.Fatalf("could not inspect the native PF recovery transaction: %v", err)
	}
	watermark = view.Responses[0].GetResponseRange().Kvs
	history := view.Responses[2].GetResponseRange().Kvs
	sample := view.Responses[3].GetResponseRange().Kvs
	var observation domain.SignedRouteStageObservation
	if len(watermark) != 1 || len(history) != 1 || len(sample) != 1 || view.Responses[1].GetResponseRange().Count != 0 ||
		watermark[0].ModRevision != receiptRevision || history[0].ModRevision != event[0].ModRevision ||
		sample[0].ModRevision <= event[0].ModRevision || json.Unmarshal(sample[0].Value, &observation) != nil ||
		observation.Verify(signer) != nil || !observation.Observation.Matches(original) {
		t.Fatal("fresh native readback must clear conflict without reinstalling or forgetting history")
	}
	waitWork(confirmed, "", confirmed)
	final, err := intent.Txn(ctx).Then(clientv3.OpGet(linuxRoot+"guard-change"), clientv3.OpGet(linuxRoot+"activated"),
		clientv3.OpGet(linuxRoot+"observations/"+encode([]byte(linuxActivation.Receipt.Permit.Target.StepID)))).Commit()
	if err != nil || len(final.Responses) != 3 {
		t.Fatalf("could not inspect the resumed guard: %v", err)
	}
	changes, activation := final.Responses[0].GetResponseRange().Kvs, final.Responses[1].GetResponseRange().Kvs
	var resumed domain.RouteStageGuardChange
	var activeObservation domain.SignedRouteStageObservation
	samples := final.Responses[2].GetResponseRange().Kvs
	if len(changes) != 1 || len(activation) != 1 || json.Unmarshal(changes[0].Value, &resumed) != nil ||
		resumed.Action != "resume" || resumed.Fence <= protection.Fence || string(activation[0].Value) != string(linuxProof) ||
		activation[0].ModRevision != local.Kvs[0].ModRevision {
		t.Fatal("resuming protection replaced history or failed to advance the change fence")
	}
	if len(samples) != 1 || json.Unmarshal(samples[0].Value, &activeObservation) != nil ||
		activeObservation.Observation.GuardChangeFence != resumed.Fence || activeObservation.Observation.NativeGuardDigest == "" {
		t.Fatal("fresh readiness did not bind the current guard fence and actual native measurement")
	}
	for _, listener := range nodes.authorized[guardScope] {
		if _, err := listener.ClaimRouteStageGuardChange(ctx, &v1.ClaimRouteStageGuardChangeRequest{SignedReceipt: linuxProof, Change: issued.Kvs[0].Value}); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("stale protection permit survived a newer resume fence: %v", err)
		}
	}
	t.Logf("both Work replicas recovered the original %s activation, retained history and accepted fresh native readback at revision %d", platform, sample[0].ModRevision)
	writeServeTestFile(t, "/tmp/mixed-confirmed-restoration-checked", []byte("checked\n"))
}

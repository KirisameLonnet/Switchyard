//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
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

func verifyMixedConfirmedPFDrift(t *testing.T, ctx context.Context, config serveConfig, intent *clientv3.Client,
	first, second *http.Client, key ed25519.PublicKey, query string, release domain.RouteStageRelease,
	permit domain.RouteStagePermit, receiptRevision int64, nodes mixedStageNodeClients,
) {
	t.Helper()
	confirmed := v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED
	conflicted := v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFLICTED
	waitWork := func(phase v1.RoutedInstallationPhase, reason string) {
		t.Helper()
		for _, replica := range []*http.Client{first, second} {
			waitServeTestWithin(t, ctx, nil, 15*time.Second, "verified mixed Work conflict state", func() bool {
				code, raw := serveTestRequest(t, ctx, replica, http.MethodGet, "/v1/commit-work"+query, nil, false)
				var result v1.GetCommitWorkResponse
				if code != http.StatusOK || protojson.Unmarshal(raw, &result) != nil ||
					result.GetWorkId() != release.WorkID || result.GetPlanHash() != release.PlanHash {
					return false
				}
				installation := result.GetRoutedInstallation()
				nodes := installation.GetNodes()
				return installation.GetPhase() == phase && len(nodes) == 2 &&
					nodes[0].GetNodeId() == mixedLinuxScope.NodeID && nodes[0].GetPhase() == confirmed &&
					nodes[0].GetConfirmedRevision() == release.Revision &&
					nodes[1].GetNodeId() == mixedPFScope.NodeID && nodes[1].GetPhase() == phase &&
					nodes[1].GetConfirmedRevision() == release.Revision && nodes[1].GetConflictReason() == reason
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
	root := mixedStagePrefix(config.ETCD.Root, mixedPFScope)
	step := encode([]byte(permit.Target.StepID))
	conflictKey, sampleKey := root+"conflicts/"+step, root+"observations/"+step
	waitMarker("mixed-confirmed-gateway-edited")
	waitWork(conflicted, domain.OPNsenseConflictGateway)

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
	signer := domain.NodeRecoverySigner{Scope: mixedPFScope, PublicKey: encode(key)}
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
	for _, listener := range nodes.authorized[mixedLinuxScope] {
		if _, err := listener.RecordRouteStageConflict(ctx, request); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("foreign scope submitted the observed PF conflict: %v", err)
		}
	}
	t.Logf("both formal Work replicas showed signed PF conflict at revision %d with original activation %d: %s",
		event[0].ModRevision, receiptRevision, event[0].Value)
	writeServeTestFile(t, "/tmp/mixed-confirmed-conflict-checked", []byte("checked\n"))
	waitMarker("mixed-confirmed-gateway-restored")
	waitWork(confirmed, "")
	for _, listener := range nodes.authorized[mixedPFScope] {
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
	waitWork(confirmed, "")
	t.Logf("both Work replicas recovered the original PF activation, retained history and accepted fresh native readback at revision %d", sample[0].ModRevision)
	writeServeTestFile(t, "/tmp/mixed-confirmed-restoration-checked", []byte("checked\n"))
}

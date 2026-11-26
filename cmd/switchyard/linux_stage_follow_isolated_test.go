//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

func verifyLinuxStageFollower(t *testing.T, ctx context.Context, intent *clientv3.Client, prefix string,
	permits []domain.RouteStagePermit, key ed25519.PrivateKey, query string, first, second *http.Client,
) {
	t.Helper()
	encoded := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	read := func(p domain.RouteStagePermit) (int64, int64) {
		t.Helper()
		signer := domain.NodeRecoverySigner{Scope: p.Target.Scope, PublicKey: encoded(string(key.Public().(ed25519.PublicKey)))}
		proof, err := intent.Txn(ctx).Then(
			clientv3.OpGet(prefix+"receipts/"+encoded(p.OperationID)),
			clientv3.OpGet(prefix+"ready/"+encoded(p.Target.StepID)),
			clientv3.OpGet(prefix+"observations/"+encoded(p.Target.StepID)),
		).Commit()
		if err != nil {
			t.Fatal(err)
		}
		history := proof.Responses[0].GetResponseRange().Kvs
		ready := proof.Responses[1].GetResponseRange().Kvs
		observed := proof.Responses[2].GetResponseRange().Kvs
		var signed domain.SignedRouteStageReceipt
		if len(history) != 1 || len(ready) != 1 || history[0].Version != 1 || ready[0].ModRevision != history[0].ModRevision ||
			json.Unmarshal(history[0].Value, &signed) != nil || signed.Verify(p, signer) != nil {
			t.Fatalf("unattended node did not record exact readiness for %s", p.Target.Stage)
		}
		if len(observed) == 0 {
			return ready[0].ModRevision, 0
		}
		var replay domain.SignedRouteStageObservation
		if len(observed) != 1 || json.Unmarshal(observed[0].Value, &replay) != nil ||
			replay.Verify(signer) != nil || !replay.Observation.Matches(signed) {
			t.Fatalf("unattended node renewed a different result for %s", p.Target.Stage)
		}
		return ready[0].ModRevision, observed[0].Version
	}
	waitLinuxStageMarker(t, ctx, "follow-drift", 22*time.Second)
	revisions := make([]int64, len(permits))
	samples := make([]int64, len(permits))
	for i, permit := range permits {
		revisions[i], samples[i] = read(permit)
	}
	hash := permits[0].Assignment.Release.PlanHash
	checkLinuxStageWorkAwaiting(t, ctx, query, hash, first, second)
	writeServeTestFile(t, "/tmp/linux-stage-follow-restart", []byte("repair and restart\n"))
	waitLinuxStageMarker(t, ctx, "follow-observed", 22*time.Second)
	for i, permit := range permits {
		revision, count := read(permit)
		if revision != revisions[i] || count <= samples[i] {
			t.Fatalf("restarted follower did not preserve and reobserve %s", permit.Target.Stage)
		}
	}
	checkLinuxStageWorkAwaiting(t, ctx, query, hash, first, second)
	t.Logf("actual Linux follower waited for permits, completed all native preparations, detected egress failure and resumed signed observations through the other Work replica for %s", hash)
}

func verifyLinuxStageFollowActivation(t *testing.T, ctx context.Context, intent *clientv3.Client, prefix string,
	hold, activate domain.RouteStagePermit, key ed25519.PrivateKey, query string, first, second *http.Client,
) {
	t.Helper()
	encode := base64.RawURLEncoding.EncodeToString
	signer := domain.NodeRecoverySigner{Scope: activate.Target.Scope, PublicKey: encode(key.Public().(ed25519.PublicKey))}
	read := func() (installed, guard, path int64) {
		t.Helper()
		view, err := intent.Txn(ctx).Then(
			clientv3.OpGet(prefix+"ready/"+encode([]byte(hold.Target.StepID))),
			clientv3.OpGet(prefix+"receipts/"+encode([]byte(activate.OperationID))),
			clientv3.OpGet(prefix+"activated"),
			clientv3.OpGet(prefix+"guard-observations/"+encode([]byte(hold.Target.StepID))),
			clientv3.OpGet(prefix+"observations/"+encode([]byte(activate.Target.StepID))),
		).Commit()
		if err != nil || len(view.Responses) != 5 {
			t.Fatalf("read unattended activation: %v", err)
		}
		for _, result := range view.Responses {
			if len(result.GetResponseRange().Kvs) != 1 {
				t.Fatal("unattended activation did not publish all native evidence")
			}
		}
		protection := view.Responses[0].GetResponseRange().Kvs[0]
		activation := view.Responses[1].GetResponseRange().Kvs[0]
		watermark := view.Responses[2].GetResponseRange().Kvs[0]
		held := view.Responses[3].GetResponseRange().Kvs[0]
		observed := view.Responses[4].GetResponseRange().Kvs[0]
		pin, pinned := activate.LocalProtectionPin()
		var holdProof, activeProof domain.SignedRouteStageReceipt
		var guardProof domain.SignedRouteStageGuardObservation
		var current domain.SignedRouteStageObservation
		if !pinned || pin.ReadyRevision != protection.ModRevision || activation.ModRevision != watermark.ModRevision ||
			json.Unmarshal(protection.Value, &holdProof) != nil || holdProof.Verify(hold, signer) != nil ||
			json.Unmarshal(activation.Value, &activeProof) != nil || activeProof.Verify(activate, signer) != nil ||
			json.Unmarshal(held.Value, &guardProof) != nil || guardProof.Verify(signer) != nil ||
			!guardProof.Observation.Matches(holdProof, activeProof, pin) ||
			json.Unmarshal(observed.Value, &current) != nil || current.Verify(signer) != nil || !current.Observation.Matches(activeProof) {
			t.Fatal("unattended activation evidence did not match its native receipt and protection pin")
		}
		return activation.ModRevision, held.Version, observed.Version
	}
	waitLinuxStageMarker(t, ctx, "follow-activated", 22*time.Second)
	activation, guard, path := read()
	writeServeTestFile(t, "/tmp/linux-stage-follow-switch-replica", []byte("switch\n"))
	waitLinuxStageMarker(t, ctx, "follow-activation-observed", 20*time.Second)
	after, newGuard, newPath := read()
	if after != activation || newGuard <= guard || newPath <= path {
		t.Fatal("the restarted node did not renew both native observations while preserving the activation")
	}
	hash := activate.Assignment.Release.PlanHash
	for _, client := range []*http.Client{first, second} {
		code, body := serveTestRequest(t, ctx, client, http.MethodGet, "/v1/commit-work"+query, nil, false)
		var response v1.GetCommitWorkResponse
		if code != http.StatusOK || protojson.Unmarshal(body, &response) != nil || response.PlanHash != hash ||
			response.GetRoutedInstallation().GetPhase() != v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_PARTIAL {
			t.Fatalf("official Work did not retain only the Linux installation: %d %s", code, body)
		}
	}
	t.Logf("actual Linux stage follower prepared and activated %s and restarted on the other Work listener without rewriting native chains", hash)
}

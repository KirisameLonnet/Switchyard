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

//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

func linuxStageProtectionFixture() bool {
	return os.Getenv("SWITCHYARD_LINUX_STAGE") == "protect"
}

func verifyLinuxStageProtection(t *testing.T, ctx context.Context, scope domain.NodeRecoveryScope, intent *clientv3.Client,
	prefix string, permit domain.RouteStagePermit, key ed25519.PrivateKey, query string, first, second *http.Client,
) {
	t.Helper()
	encode := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	historyKey, readyKey := prefix+"receipts/"+encode(permit.OperationID), prefix+"ready/"+encode(permit.Target.StepID)
	assertLedger := func(expectReceipt []byte) {
		t.Helper()
		txn, err := intent.Txn(ctx).Then(clientv3.OpGet(historyKey), clientv3.OpGet(readyKey)).Commit()
		if err != nil || len(txn.Responses) != 2 {
			t.Fatalf("read the actual protect-stage keys: %v", err)
		}
		history := txn.Responses[0].GetResponseRange().Kvs
		ready := txn.Responses[1].GetResponseRange().Kvs
		if expectReceipt == nil {
			if len(history) != 0 || len(ready) != 0 {
				t.Fatal("a killed process with only a pending write produced live readiness")
			}
			return
		}
		if len(history) != 1 || len(ready) != 1 || history[0].Version != 1 || ready[0].Version != 1 ||
			history[0].ModRevision != ready[0].ModRevision || !bytes.Equal(history[0].Value, expectReceipt) {
			t.Fatal("the recovered exact signed protection and ready record were not created atomically")
		}
	}

	writeServeTestJSON(t, filepath.Join(linuxStageFixture, "protect-permit.json"), permit)
	writeServeTestFile(t, "/tmp/linux-stage-request", []byte("ready\n"))
	waitLinuxStageMarker(t, ctx, "protect-crashed", 25*time.Second)
	assertLedger(nil)
	checkLinuxStageWorkAwaiting(t, ctx, query, permit.Assignment.Release.PlanHash, first, second)
	writeServeTestFile(t, "/tmp/linux-stage-protect-recover", []byte("recover\n"))
	waitLinuxStageMarker(t, ctx, "protect-recovered", 16*time.Second)

	signer := domain.NodeRecoverySigner{Scope: scope, PublicKey: encode(string(key.Public().(ed25519.PublicKey)))}
	var proof domain.SignedRouteStageReceipt
	if readAuthorizeInput("/tmp/linux-stage-protect-receipt.json", &proof, 32<<10) != nil || proof.Verify(permit, signer) != nil {
		t.Fatal("the recovered pending operation produced no valid signed Linux guard")
	}
	var sample domain.SignedRouteStageObservation
	if readAuthorizeInput("/tmp/linux-stage-protect-observation.json", &sample, 32<<10) != nil ||
		sample.Verify(signer) != nil || !sample.Observation.Matches(proof) {
		t.Fatal("the other Work replica did not record a new observation of the exact guard")
	}
	assertLedger([]byte(testJSON(t, proof)))
	samples, err := intent.Get(ctx, prefix+"observations/"+encode(permit.Target.StepID))
	if err != nil || len(samples.Kvs) != 1 || samples.Kvs[0].Version != 1 ||
		!bytes.Equal(samples.Kvs[0].Value, []byte(testJSON(t, sample))) {
		t.Fatal("native guard loss wrote new readiness or the verified refresh was not retained")
	}
	checkLinuxStageWorkAwaiting(t, ctx, query, permit.Assignment.Release.PlanHash, first, second)
	t.Logf("native Linux ProtectIngress %s recovered after SIGKILL without a second nftables write; two replicas retained one receipt and Work remained awaiting",
		permit.Assignment.Release.PlanHash)
}

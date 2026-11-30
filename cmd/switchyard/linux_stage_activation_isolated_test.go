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
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

func linuxStageActivationFixture() bool {
	mode := os.Getenv("SWITCHYARD_LINUX_STAGE")
	return mode == "activate" || mode == "activate-compensate" || mode == "activate-guard" || mode == "activate-expiry" || mode == "activate-upgrade"
}

func verifyLinuxStageActivation(t *testing.T, ctx context.Context, dir string, intent *clientv3.Client, root string,
	assignment domain.RouteStageAssignment, key ed25519.PrivateKey, query string, first, second *http.Client,
	replicas routedSchedulingReplicas, run func(string, any, any),
) {
	t.Helper()
	recoverToHold := os.Getenv("SWITCHYARD_LINUX_STAGE") == "activate-compensate"
	guardHandoff := os.Getenv("SWITCHYARD_LINUX_STAGE") == "activate-guard"
	expired := os.Getenv("SWITCHYARD_LINUX_STAGE") == "activate-expiry"
	encode := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	scope := assignment.Scope
	prefix := root + "/tenants/" + encode(scope.TenantID) + "/nodes/" + encode(scope.NodeID) +
		"/namespaces/" + encode(scope.NamespaceID) + "/route-stages/"
	var guard domain.RouteStagePermit
	for _, step := range []struct {
		stage domain.NativeStage
		file  string
	}{{domain.PrepareEgress, "egress"}, {domain.PrepareReturn, "return"}, {domain.ProtectIngress, "protect"}} {
		var permit domain.RouteStagePermit
		run("issue-route-stage", routeStageIssueRequest{assignment, step.stage, "linux-activation-" + step.file, 90}, &permit)
		writeServeTestJSON(t, filepath.Join(linuxStageFixture, step.file+"-permit.json"), permit)
		if step.stage == domain.ProtectIngress {
			guard = permit
		}
	}
	writeServeTestFile(t, "/tmp/linux-stage-request", []byte("ready\n"))
	waitLinuxStageMarker(t, ctx, "activation-prepared", 20*time.Second)

	var activate domain.RouteStagePermit
	lifetime := uint32(45)
	if guardHandoff || expired {
		lifetime = 16
	}
	run("issue-route-stage", routeStageIssueRequest{assignment, domain.ActivateIngress, "linux-stage-native-activate", lifetime}, &activate)
	if len(activate.Prerequisites) != 3 || !activate.Valid() || activate.Assignment != assignment {
		t.Fatal("formal activation did not bind the three local preparation receipts")
	}
	writeServeTestJSON(t, "/tmp/linux-stage-activate-permit.json", activate)
	waitLinuxStageMarker(t, ctx, "activation-killed", 22*time.Second)

	keys := []string{prefix + "receipts/" + encode(activate.OperationID), prefix + "ready/" + encode(activate.Target.StepID), prefix + "activated"}
	assertLedger := func(expected []byte) {
		t.Helper()
		rows, err := intent.Txn(ctx).Then(clientv3.OpGet(keys[0]), clientv3.OpGet(keys[1]), clientv3.OpGet(keys[2])).Commit()
		if err != nil || len(rows.Responses) != 3 {
			t.Fatalf("read the native activation publication ledger: %v", err)
		}
		var revision int64
		for i, result := range rows.Responses {
			items := result.GetResponseRange().Kvs
			if expected == nil {
				if len(items) != 0 {
					t.Fatal("a pending or compensated activation published readiness")
				}
				continue
			}
			if len(items) != 1 || items[0].Version != 1 || !bytes.Equal(expected, items[0].Value) ||
				i != 0 && revision != items[0].ModRevision {
				t.Fatal("the exact signed activation, readiness and installed waterline were not atomic")
			}
			revision = items[0].ModRevision
		}
	}
	assertLedger(nil)
	checkLinuxStageWorkAwaiting(t, ctx, query, assignment.Release.PlanHash, first, second)
	if expired {
		renewed := recoverLinuxStageAfterExpiry(t, ctx, dir, replicas, activate, func() { assertLedger(nil) }, run)
		activate = renewed
		keys[0] = prefix + "receipts/" + encode(activate.OperationID)
	}
	if recoverToHold {
		if response, err := intent.Delete(ctx, prefix+"ready/"+encode(guard.Target.StepID)); err != nil || response.Deleted != 1 {
			t.Fatalf("the test did not withdraw the actual pinned guard: %v", err)
		}
	}
	if !expired {
		writeServeTestFile(t, "/tmp/linux-stage-activation-resume", []byte("resume\n"))
	}
	if guardHandoff {
		verifyLinuxStageGuardHandoff(t, ctx, intent, prefix, activate, guard)
	}
	waitLinuxStageMarker(t, ctx, "activation-finished", 18*time.Second)
	if recoverToHold {
		assertLedger(nil)
		checkLinuxStageWorkAwaiting(t, ctx, query, assignment.Release.PlanHash, first, second)
		t.Logf("actual Linux ActivateIngress %s returned the killed unacknowledged batch to its exact owned drop-only semantics after the pinned guard was withdrawn", assignment.Release.PlanHash)
		return
	}

	var proof domain.SignedRouteStageReceipt
	var sample domain.SignedRouteStageObservation
	signer := domain.NodeRecoverySigner{Scope: scope,
		PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	if readAuthorizeInput("/tmp/linux-stage-activation-receipt.json", &proof, 32<<10) != nil || proof.Verify(activate, signer) != nil ||
		readAuthorizeInput("/tmp/linux-stage-activation-observation.json", &sample, 32<<10) != nil ||
		sample.Verify(signer) != nil || !sample.Observation.Matches(proof) {
		t.Fatal("the exact native activation receipt and follow-up measurement were not preserved across replicas")
	}
	assertLedger([]byte(testJSON(t, proof)))
	for _, client := range []*http.Client{first, second} {
		code, body := serveTestRequest(t, ctx, client, http.MethodGet, "/v1/commit-work"+query, nil, false)
		var work v1.GetCommitWorkResponse
		if code != http.StatusOK || protojson.Unmarshal(body, &work) != nil ||
			work.GetRoutedInstallation().GetPhase() != v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_PARTIAL ||
			work.PlanHash != assignment.Release.PlanHash {
			t.Fatalf("official Work did not show only Linux installed: %d %s", code, body)
		}
	}
	if expired {
		t.Logf("actual Linux ActivateIngress %s reached partial Work under the renewed attempt, with the independent PF scope awaiting", assignment.Release.PlanHash)
	} else {
		t.Logf("actual Linux ActivateIngress %s recovered both marked native chains after SIGKILL, proved the exact activated revision through two mTLS replicas and left independent PF awaiting", assignment.Release.PlanHash)
	}
}

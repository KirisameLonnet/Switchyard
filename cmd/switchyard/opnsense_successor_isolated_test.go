//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/domain"
)

const pfSuccessorOperation = "pf-successor"

func readOPNsenseSuccessorObservations(t *testing.T, ctx context.Context,
	previousA, previousB domain.OPNsenseRuleEvidence,
) (domain.OPNsenseRuleEvidence, domain.OPNsenseRuleEvidence) {
	t.Helper()
	const file = "/tmp/pf-successor-observation.json"
	waitServeTestWithin(t, ctx, nil, 18*time.Second, "fresh native OPNsense successor inputs", func() bool {
		_, err := os.Stat(file)
		return err == nil
	})
	var observed struct {
		Fixture    string                        `json:"switchyardFixture"`
		Candidates []domain.OPNsenseRuleEvidence `json:"candidates"`
		MTU        uint32                        `json:"interfaceMtu"`
	}
	if err := readAuthorizeInput(file, &observed, 32<<10); err != nil {
		t.Fatalf("could not decode the actual native successor inputs: %v", err)
	}
	if observed.Fixture != "pf-scoped-release" || observed.MTU != 1500 || len(observed.Candidates) != 2 {
		t.Fatal("missing native successor inputs")
	}
	a, b := observed.Candidates[0], observed.Candidates[1]
	previousA.Rule.CurrentGateway = previousB.Rule.TargetGateway
	previousB.Rule.CurrentGateway = previousB.Rule.TargetGateway
	if !a.Valid() || !b.Valid() || a.Rule != previousA.Rule || b.Rule != previousB.Rule ||
		a.PFRulesDigest != b.PFRulesDigest || a.PFRulesDigest == previousA.PFRulesDigest {
		t.Fatal("successor inputs did not observe the installed gateway as the new native pre-state")
	}
	return a, b
}

func verifyOPNsenseGuestSuccessor(t *testing.T, ctx context.Context, dir string, config serveConfig, intent *clientv3.Client,
	first, second *http.Client, oldWorkID, planHash string, candidate []byte,
) {
	t.Helper()
	submit := []byte(testJSON(t, map[string]any{"tenantId": pfReleaseTenant, "resourceId": "policy", "expectedRevision": "1",
		"requestId": "pf-request-2", "idempotencyKey": "pf-once-2", "intentJson": base64.StdEncoding.EncodeToString(candidate), "planHash": planHash}))
	code, data := serveTestRequest(t, ctx, second, http.MethodPost, "/v1/intent:submit", submit, true)
	var release v1.SubmitIntentResponse
	if code != http.StatusOK || protojson.Unmarshal(data, &release) != nil || release.Revision != 2 ||
		release.WorkId == "" || release.WorkId == oldWorkID {
		t.Fatalf("official successor publication failed: HTTP %d (%s)", code, data)
	}
	checkWork := func(client *http.Client, workID string, phase v1.RoutedInstallationPhase, revision uint64) *v1.GetCommitWorkResponse {
		t.Helper()
		path := "/v1/commit-work?tenantId=" + pfReleaseTenant + "&resourceId=policy&workId=" + workID
		code, data := serveTestRequest(t, ctx, client, http.MethodGet, path, nil, false)
		var work v1.GetCommitWorkResponse
		if code != http.StatusOK || protojson.Unmarshal(data, &work) != nil || work.WorkId != workID {
			t.Fatalf("official successor Work failed: HTTP %d (%s)", code, data)
		}
		status := work.GetRoutedInstallation()
		nodes := status.GetNodes()
		if status.GetPhase() != phase || status.GetDesiredRevision() != 2 || len(nodes) != 1 ||
			nodes[0].GetPhase() != phase || nodes[0].GetNodeId() != pfReleaseNode || nodes[0].GetNamespaceId() != pfReleaseScope ||
			nodes[0].GetConfirmedRevision() != revision || (len(nodes[0].GetObservedDigest()) == 64) != (revision != 0) {
			t.Fatalf("unexpected successor status for %s: %s", workID, status)
		}
		return &work
	}
	const awaiting = v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_AWAITING_CONFIRMATION
	const confirmed = v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED
	const superseded = v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_SUPERSEDED
	const unknown = v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_UNKNOWN
	work := checkWork(first, release.WorkId, awaiting, 1)
	if work.PlanHash != planHash || len(work.ArtifactDigest) != 64 {
		t.Fatal("official Work changed the successor plan or artifact identity")
	}
	var previous domain.SignedOPNsenseInstallation
	if readAuthorizeInput(pfGuestSignedReceipt, &previous, 16<<10) != nil || previous.Installation.Permit.ReleaseWorkID != oldWorkID {
		t.Fatal("missing authentic predecessor receipt")
	}
	permit := previous.Installation.Permit
	permit.OperationID, permit.NodeFence = pfSuccessorOperation, 2
	permit.ExpectedCurrentRevision, permit.TargetRevision, permit.InputGeneration = 1, 2, 2
	permit.ReleaseWorkID, permit.PlanHash, permit.ArtifactDigest = release.WorkId, planHash, work.ArtifactDigest
	permit.ExpiresAt = time.Now().Add(2 * time.Minute).UTC().Format(time.RFC3339)
	operator := filepath.Join(dir, "pf-authorize.json")
	issue := func(p domain.OPNsensePlanPermit, accept bool) {
		t.Helper()
		file := filepath.Join(dir, "permit-successor.json")
		writeServeTestJSON(t, file, p)
		out, err := exec.CommandContext(ctx, "/tmp/switchyard", "authorize-opnsense", "--config", operator, "--permit", file).CombinedOutput()
		if (err == nil) != accept || !accept && !bytes.Contains(out, []byte(etcd.ErrOPNsensePermit.Error())) {
			t.Fatalf("official successor permit accepted=%t, wanted %t: %v (%s)", err == nil, accept, err, out)
		}
	}
	bad := permit
	bad.ExpectedCurrentRevision = 0
	issue(bad, false)
	issue(permit, true)
	req := etcd.OPNsensePlanRequest{NodeRecoveryScope: permit.NodeRecoveryScope, OperationID: permit.OperationID,
		NodeFence: permit.NodeFence, ExpectedCurrentRevision: permit.ExpectedCurrentRevision, Leases: permit.Leases}
	writeServeTestJSON(t, "/tmp/pf-successor-request.json", req)
	const signedFile = "/tmp/pf-successor-signed.json"
	waitServeTestWithin(t, ctx, nil, 58*time.Second, "real second native installation", func() bool {
		_, err := os.Stat(signedFile)
		return err == nil
	})
	var installed domain.SignedOPNsenseInstallation
	if readAuthorizeInput(signedFile, &installed, 16<<10) != nil || !reflect.DeepEqual(installed.Installation.Permit, permit) ||
		installed.Installation.ManagementDigest != previous.Installation.ManagementDigest ||
		installed.Installation.RulesDigest == previous.Installation.RulesDigest {
		t.Fatal("the real native successor did not sign the intended new PF state and management path")
	}
	checkWork(second, release.WorkId, awaiting, 1)
	encode := base64.RawURLEncoding.EncodeToString
	prefix := config.ETCD.Root + "/tenants/" + encode([]byte(permit.TenantID)) + "/nodes/" + encode([]byte(permit.NodeID)) +
		"/namespaces/" + encode([]byte(permit.NamespaceID))
	history := func(operation string) string { return prefix + "/opnsense-receipts/" + encode([]byte(operation)) }
	watermark := prefix + "/opnsense-confirmed"
	record := func() {
		t.Helper()
		out, err := exec.CommandContext(ctx, "/tmp/switchyard", "record-opnsense-receipt", "--config", operator, "--receipt", signedFile).CombinedOutput()
		if err != nil || !bytes.Equal(bytes.TrimSpace(out), []byte(testJSON(t, installed))) {
			t.Fatalf("successor receipt failed: %v (%s)", err, out)
		}
	}
	record()
	readVersion := func() int64 {
		t.Helper()
		reply, err := intent.Txn(ctx).Then(clientv3.OpGet(history("pf-initial")), clientv3.OpGet(history(permit.OperationID)), clientv3.OpGet(watermark)).Commit()
		if err != nil || len(reply.Responses) != 3 {
			t.Fatalf("failed to read the two histories and latest receipt watermark: %v", err)
		}
		prior, next, mark := reply.Responses[0].GetResponseRange().Kvs, reply.Responses[1].GetResponseRange().Kvs, reply.Responses[2].GetResponseRange().Kvs
		if len(prior) != 1 || len(next) != 1 || len(mark) != 1 || prior[0].CreateRevision != prior[0].ModRevision ||
			next[0].CreateRevision != next[0].ModRevision || next[0].ModRevision != mark[0].ModRevision || prior[0].ModRevision >= next[0].ModRevision ||
			!bytes.Equal(prior[0].Value, []byte(testJSON(t, previous))) || !bytes.Equal(next[0].Value, mark[0].Value) {
			t.Fatal("successor receipt did not advance only the watermark while preserving both immutable histories")
		}
		return mark[0].ModRevision
	}
	version := readVersion()
	record()
	if readVersion() != version {
		t.Fatal("successor receipt replay rewrote the watermark")
	}
	checkWork(first, release.WorkId, confirmed, 2)
	checkWork(second, release.WorkId, confirmed, 2)
	checkWork(first, oldWorkID, superseded, 2)
	writeServeTestFile(t, "/tmp/pf-successor-recorded", []byte("recorded\n"))
	waitServeTestWithin(t, ctx, nil, 24*time.Second, "read-only and exact activation replay of confirmed successor", func() bool {
		_, err := os.Stat("/tmp/pf-successor-replayed")
		return err == nil
	})
	issue(permit, true)
	if _, err := intent.Put(ctx, watermark, testJSON(t, installed)); err != nil {
		t.Fatal(err)
	}
	issue(permit, false)
	checkWork(first, release.WorkId, unknown, 0)
	writeServeTestFile(t, "/tmp/pf-successor-watermark-changed", []byte("changed\n"))
	waitServeTestWithin(t, ctx, nil, 12*time.Second, "live node refuses a non-atomic successor watermark", func() bool {
		_, err := os.Stat("/tmp/pf-successor-watermark-refused")
		return err == nil
	})
	t.Logf("two official serve replicas confirmed the second native Work %s at PlanHash %s and superseded the first; a rewritten watermark refused issuer and guest replay", permit.ReleaseWorkID, planHash)
}

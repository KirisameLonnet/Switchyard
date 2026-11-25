//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strconv"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

func serveTestRoutedUpgrade(t *testing.T, ctx context.Context, dir, operator string, config serveConfig, intent *clientv3.Client, first, second *http.Client,
	inputs domain.CompilationInputs, policy []byte, native nodeRoutedPreparationConfig, previous domain.RoutedPlanPermit,
	operationID, rollbackID string, issue func(domain.RoutedPlanPermit, bool),
) {
	t.Helper()
	firstReceipt := firstServeTestRoutedReceipt(t, ctx, dir, operator, config, intent)
	initialInputs := inputs
	replace := func(raw []byte) []byte {
		changed := bytes.ReplaceAll(raw, []byte("2001:db8:80::1"), []byte("2001:db8:80::2"))
		return bytes.ReplaceAll(changed, []byte("2001:db8:1::2"), []byte("2001:db8:1::4"))
	}
	inputs.Inventory.Content = replace(inputs.Inventory.Content)
	inputs.Inventory.Digest = serveTestDigest(inputs.Inventory.Content)
	publish := func(stage, operation string, candidate []byte) {
		t.Helper()
		waitRoutedPreflight(t, ctx, stage+"-bases")
		inputs = updateRoutedNativeBases(t, inputs)
		registerServeCompilationInputs(t, ctx, dir, config, inputs)
		next := publishRoutedVersion(t, ctx, first, second, inputs, candidate, previous, operation)
		issue(next, true)
		native.Request.OperationID, native.Request.NodeFence, native.Request.ExpectedCurrentRevision = operation, next.NodeFence, next.ExpectedCurrentRevision
		writeServeTestJSON(t, "/tmp/switchyard-routed-fixture/"+stage+".json", native)
		if stage == "upgrade" {
			noWatermark := native
			noWatermark.JournalDirectory = "/tmp/empty-routed-journal"
			writeServeTestJSON(t, "/tmp/switchyard-routed-fixture/missing-watermark.json", noWatermark)
		}
		writeServeTestFile(t, "/tmp/routed-preflight-"+stage+"-ready", []byte("ready\n"))
		waitServeTestWithin(t, ctx, nil, 40*time.Second, "the native route revision "+stage, func() bool {
			_, err := os.Stat("/tmp/routed-preflight-" + stage + "-done")
			return err == nil
		})
		previous = next
	}
	publish("upgrade", operationID, replace(policy))
	inputs.Inventory = initialInputs.Inventory
	publish("rollback", rollbackID, policy)
	verifyServeTestRoutedReceipts(t, ctx, dir, operator, config, intent, firstReceipt)
	workPath := "/v1/commit-work?tenantId=" + previous.TenantID + "&resourceId=" + previous.ReleaseResourceID + "&workId="
	checkWork := func(id string, phase v1.RoutedInstallationPhase) {
		t.Helper()
		code, raw := serveTestRequest(t, ctx, first, http.MethodGet, workPath+id, nil, false)
		var work v1.GetCommitWorkResponse
		if code != http.StatusOK || protojson.Unmarshal(raw, &work) != nil || work.GetRoutedInstallation().GetPhase() != phase ||
			work.GetRoutedInstallation().GetDesiredRevision() != 3 || len(work.GetRoutedInstallation().GetNodes()) != 1 ||
			work.GetRoutedInstallation().Nodes[0].GetConfirmedRevision() != 3 {
			t.Fatalf("Work did not reflect the superseded release or current installation: HTTP %d (%s)", code, raw)
		}
	}
	checkWork(firstReceipt.Installation.Permit.ReleaseWorkID, v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_SUPERSEDED)
	checkWork(previous.ReleaseWorkID, v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED)
	t.Log("official Work reported the old release as superseded and the current desired and observed node revision as three")
	t.Log("official replicas published two versions using the previous installed Linux digests and assigned them with higher node fences")
}

func updateRoutedNativeBases(t *testing.T, inputs domain.CompilationInputs) domain.CompilationInputs {
	t.Helper()
	var bases map[string]string
	if err := readAuthorizeInput("/tmp/routed-upgrade-bases.json", &bases, 4096); err != nil || len(bases) != 2 ||
		len(bases["prerouting"]) != 64 || len(bases["forwarding"]) != 64 {
		t.Fatal("missing actual native chain digests from the confirmed revision")
	}
	var capability map[string]any
	if err := json.Unmarshal(inputs.Capabilities.Content, &capability); err != nil {
		t.Fatal(err)
	}
	routing := capability["nodes"].([]any)[0].(map[string]any)
	for chain, digest := range bases {
		routing[chain].(map[string]any)["baseDigest"] = digest
	}
	inputs.Capabilities.Content = []byte(testJSON(t, capability))
	inputs.Capabilities.Digest = serveTestDigest(inputs.Capabilities.Content)
	inputs.Generation++
	return inputs
}

func publishRoutedVersion(t *testing.T, ctx context.Context, first, second *http.Client, inputs domain.CompilationInputs,
	policy []byte, previous domain.RoutedPlanPermit, operationID string,
) domain.RoutedPlanPermit {
	t.Helper()
	revision := previous.TargetRevision + 1
	request := map[string]any{"tenantId": inputs.TenantID, "resourceId": inputs.ResourceID,
		"expectedRevision": strconv.FormatUint(previous.TargetRevision, 10), "candidate": policy}
	status, body := serveTestRequest(t, ctx, first, http.MethodPost, "/v1/intent:preview", []byte(testJSON(t, request)), true)
	var preview v1.PreviewIntentResponse
	if status != http.StatusOK || protojson.Unmarshal(body, &preview) != nil || len(preview.PlanHash) != 64 || preview.PlanHash == previous.PlanHash {
		t.Fatalf("revision %d preview did not bind a new plan: HTTP %d", revision, status)
	}
	delete(request, "candidate")
	request["intentJson"], request["planHash"] = policy, preview.PlanHash
	request["requestId"], request["idempotencyKey"] = operationID, operationID
	status, body = serveTestRequest(t, ctx, second, http.MethodPost, "/v1/intent:submit", []byte(testJSON(t, request)), true)
	var release v1.SubmitIntentResponse
	if status != http.StatusOK || protojson.Unmarshal(body, &release) != nil || release.Revision != revision {
		t.Fatalf("second replica did not publish revision %d: HTTP %d", revision, status)
	}
	workPath := "/v1/commit-work?tenantId=" + inputs.TenantID + "&resourceId=" + inputs.ResourceID + "&workId=" + release.WorkId
	status, body = serveTestRequest(t, ctx, first, http.MethodGet, workPath, nil, false)
	var work v1.GetCommitWorkResponse
	if status != http.StatusOK || protojson.Unmarshal(body, &work) != nil || len(work.ArtifactDigest) != 64 || work.PlanHash != preview.PlanHash {
		t.Fatalf("official Work did not identify the next native artifact: HTTP %d", status)
	}
	next := previous
	next.OperationID, next.NodeFence = operationID, previous.NodeFence+1
	next.TargetRevision, next.ExpectedCurrentRevision, next.InputGeneration = revision, previous.TargetRevision, inputs.Generation
	next.ReleaseWorkID, next.PlanHash, next.ArtifactDigest = release.WorkId, work.PlanHash, work.ArtifactDigest
	next.ExpiresAt = time.Now().Add(time.Minute).UTC().Format(time.RFC3339)
	return next
}

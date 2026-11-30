//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"io"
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
	"switchyard/internal/domain"
)

func verifyOPNsenseGuestReceipt(t *testing.T, ctx context.Context, dir, operator, prefix string, intent *clientv3.Client,
	first, second *http.Client, permit domain.OPNsensePlanPermit,
) {
	t.Helper()
	checkWork := func(client *http.Client, phase v1.RoutedInstallationPhase, confirmed uint64) {
		t.Helper()
		path := "/v1/commit-work?tenantId=" + permit.TenantID + "&resourceId=" + permit.ReleaseResourceID + "&workId=" + permit.ReleaseWorkID
		code, data := serveTestRequest(t, ctx, client, http.MethodGet, path, nil, false)
		var work v1.GetCommitWorkResponse
		if code != http.StatusOK || protojson.Unmarshal(data, &work) != nil || work.WorkId != permit.ReleaseWorkID ||
			work.PlanHash != permit.PlanHash || work.ArtifactDigest != permit.ArtifactDigest {
			t.Fatalf("unexpected served OPNsense Work: %d %s", code, data)
		}
		state := work.GetRoutedInstallation()
		if state.GetPhase() != phase || state.GetDesiredRevision() != permit.TargetRevision || len(state.GetNodes()) != 1 {
			t.Fatalf("unexpected served OPNsense phase %s: %s", phase, state)
		}
		node := state.Nodes[0]
		if node.Phase != phase || node.NodeId != permit.NodeID || node.NamespaceId != permit.NamespaceID ||
			node.ConfirmedRevision != confirmed || confirmed == 0 && node.ObservedDigest != "" ||
			confirmed != 0 && len(node.ObservedDigest) != 64 {
			t.Fatal("Work reported a wrong scope or an unconfirmed observation", node)
		}
	}
	const awaiting = v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_AWAITING_CONFIRMATION
	checkWork(first, awaiting, 0)
	waitServeTestWithin(t, ctx, nil, 20*time.Second, "real OPNsense signed native readback", func() bool {
		_, err := os.Stat(pfGuestSignedReceipt)
		return err == nil
	})
	var proof domain.SignedOPNsenseInstallation
	if readAuthorizeInput(pfGuestSignedReceipt, &proof, 16<<10) != nil || len(proof.Signature) != 86 ||
		!reflect.DeepEqual(proof.Installation.Permit, permit) || len(proof.Installation.RulesDigest) != 64 ||
		len(proof.Installation.ManagementDigest) != 64 {
		t.Fatal("the actual OPNsense node did not sign the precise native operation")
	}
	if opnsenseTransportFixture() {
		verifyOPNsenseGuestTransport(t, ctx, prefix, intent, proof, func() {
			checkWork(first, v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED, permit.TargetRevision)
			checkWork(second, v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED, permit.TargetRevision)
		})
		const confirmed = v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED
		checkWork(first, confirmed, permit.TargetRevision)
		checkWork(second, confirmed, permit.TargetRevision)
		return
	}
	if opnsenseFollowFixture() {
		verifyOPNsenseFollowing(t, ctx, prefix, intent, proof, func(phase v1.RoutedInstallationPhase) {
			checkWork(first, phase, permit.TargetRevision)
			checkWork(second, phase, permit.TargetRevision)
		})
		const confirmed = v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED
		checkWork(first, confirmed, permit.TargetRevision)
		checkWork(second, confirmed, permit.TargetRevision)
		return
	}
	record := func(path string) *exec.Cmd {
		return exec.CommandContext(ctx, "/tmp/switchyard", "record-opnsense-receipt", "--config", operator, "--receipt", path)
	}
	reject := func(receipt domain.SignedOPNsenseInstallation) {
		t.Helper()
		path := filepath.Join(dir, "pf-invalid-receipt.json")
		writeServeTestJSON(t, path, receipt)
		out, err := record(path).CombinedOutput()
		if err == nil || !bytes.Contains(out, []byte(domain.ErrOPNsenseReceipt.Error())) {
			t.Fatalf("center did not reject the invalid native receipt: %v (%s)", err, out)
		}
	}
	_, foreignKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := domain.SignOPNsenseInstallation(proof.Installation, foreignKey)
	clear(foreignKey)
	if err != nil {
		t.Fatal(err)
	}
	reject(foreign)
	tampered := proof
	tampered.Installation.Permit.NamespaceID = "foreign"
	reject(tampered)
	checkWork(second, awaiting, 0)

	discarded := record(pfGuestSignedReceipt)
	discarded.Stdout, discarded.Stderr = io.Discard, os.Stderr
	if err := discarded.Start(); err != nil {
		t.Fatal(err)
	}
	out, secondErr := record(pfGuestSignedReceipt).CombinedOutput()
	firstErr := discarded.Wait()
	raw := []byte(testJSON(t, proof))
	if firstErr != nil || secondErr != nil || !bytes.Equal(bytes.TrimSpace(out), raw) {
		t.Fatalf("two processes did not recover the exact proof after an intentionally discarded reply: %v, %v, %s", firstErr, secondErr, out)
	}
	historyKey := prefix + "/opnsense-receipts/" + base64.RawURLEncoding.EncodeToString([]byte(permit.OperationID))
	watermarkKey := prefix + "/opnsense-confirmed"
	checkWatermark := func() int64 {
		t.Helper()
		rows, err := intent.Txn(ctx).Then(clientv3.OpGet(historyKey), clientv3.OpGet(watermarkKey)).Commit()
		if err != nil || len(rows.Responses) != 2 {
			t.Fatalf("native OPNsense receipt is missing its durable samples: %v", err)
		}
		history, watermark := rows.Responses[0].GetResponseRange().Kvs, rows.Responses[1].GetResponseRange().Kvs
		if len(history) != 1 || len(watermark) != 1 || history[0].Lease != 0 || watermark[0].Lease != 0 ||
			history[0].CreateRevision != history[0].ModRevision || history[0].ModRevision != watermark[0].ModRevision ||
			!bytes.Equal(history[0].Value, raw) || !bytes.Equal(watermark[0].Value, raw) {
			t.Fatal("the two receipt records were not written atomically and durably")
		}
		return history[0].ModRevision
	}
	version := checkWatermark()
	if out, err := record(pfGuestSignedReceipt).CombinedOutput(); err != nil || !bytes.Equal(bytes.TrimSpace(out), raw) ||
		checkWatermark() != version {
		t.Fatal("replay changed the durable OPNsense receipt")
	}
	const confirmed = v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED
	checkWork(first, confirmed, permit.TargetRevision)
	checkWork(second, confirmed, permit.TargetRevision)
	t.Logf("both shipped replicas confirmed the signed native OPNsense Work %s at PlanHash %s; two writer processes and retry shared one receipt revision", permit.ReleaseWorkID, permit.PlanHash)
	if opnsenseSuccessorFixture() {
		writeServeTestFile(t, "/tmp/pf-gateway-receipt-recorded", []byte("recorded\n"))
		return
	}
	if opnsenseRebootFixture() {
		verifyLiveOPNsenseReboot(t, ctx, proof)
		if checkWatermark() != version {
			t.Fatal("reboot changed the immutable receipt or confirmed watermark")
		}
		checkWork(first, confirmed, permit.TargetRevision)
		checkWork(second, confirmed, permit.TargetRevision)
		return
	}
	if opnsenseReadinessFixture() {
		verifyLiveOPNsenseReadiness(t, ctx, dir, operator, prefix, intent, proof)
	} else if opnsenseCurrentObservationFixture() {
		verifyLiveOPNsenseObservation(t, ctx, proof)
		if checkWatermark() != version {
			t.Fatal("live OPNsense observation rewrote the original receipt")
		}
	}

	// A storage-level write that copies the right signed proof without the
	// same immutable history must not count as a successful native readback.
	if _, err := intent.Put(ctx, watermarkKey, string(raw)); err != nil {
		t.Fatal(err)
	}
	checkWork(second, v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_UNKNOWN, 0)
	t.Log("Work refused an isolated storage rewrite of a genuine proof without the matching atomic history")
	if opnsenseCurrentObservationFixture() && !opnsenseReadinessFixture() {
		writeServeTestFile(t, "/tmp/pf-gateway-watermark-changed", []byte("changed\n"))
		waitServeTestWithin(t, ctx, nil, 10*time.Second, "real node refusal of non-atomic watermark", func() bool {
			_, err := os.Stat("/tmp/pf-gateway-watermark-refused")
			return err == nil
		})
	}
}

func verifyLiveOPNsenseReboot(t *testing.T, ctx context.Context, installed domain.SignedOPNsenseInstallation) {
	t.Helper()
	writeServeTestFile(t, "/tmp/pf-gateway-receipt-recorded", []byte("recorded\n"))
	const file = "/tmp/pf-reboot-observation.json"
	waitServeTestWithin(t, ctx, nil, 110*time.Second, "OPNsense standard boot and native Work readback", func() bool {
		_, err := os.Stat(file)
		return err == nil
	})
	var result struct {
		BootBefore  int64  `json:"bootBefore"`
		BootAfter   int64  `json:"bootAfter"`
		PreservedID string `json:"preservedRuleUUID"`
		Observation struct {
			PlanHash    string `json:"planHash"`
			Revision    uint64 `json:"targetRevision"`
			OperationID string `json:"operationId"`
			NodeFence   uint64 `json:"nodeFence"`
			RulesDigest string `json:"activeRulesSha256"`
			Management  string `json:"managementPathSha256"`
		} `json:"observation"`
	}
	p := installed.Installation.Permit
	if err := readAuthorizeInput(file, &result, 16<<10); err != nil || result.BootBefore <= 0 || result.BootBefore >= result.BootAfter ||
		!domain.ValidOPNsenseRuleScope(result.PreservedID, "fixture", "SWY_PACKET_A") || result.Observation.PlanHash != p.PlanHash ||
		result.Observation.OperationID != p.OperationID || result.Observation.Revision != p.TargetRevision ||
		result.Observation.NodeFence != p.NodeFence || result.Observation.Management != installed.Installation.ManagementDigest ||
		len(result.Observation.RulesDigest) != 64 || result.Observation.RulesDigest == installed.Installation.RulesDigest {
		t.Fatalf("native boot did not retain the confirmed Work and independent PF rule: %v, %+v", err, result)
	}
	t.Logf("real OPNsense kernel boot time advanced %d -> %d; shipped readback matched confirmed PlanHash %s and the native recovery service owned its lease", result.BootBefore, result.BootAfter, p.PlanHash)
}

func verifyLiveOPNsenseReadiness(t *testing.T, ctx context.Context, dir, operator, prefix string, intent *clientv3.Client,
	installed domain.SignedOPNsenseInstallation,
) {
	t.Helper()
	writeServeTestFile(t, "/tmp/pf-gateway-receipt-recorded", []byte("recorded\n"))
	const file = "/tmp/pf-gateway-signed-readiness.json"
	waitServeTestWithin(t, ctx, nil, 26*time.Second, "real native scope readiness and signed management readback", func() bool {
		_, err := os.Stat(file)
		return err == nil
	})
	var ready domain.SignedOPNsenseReadiness
	if readAuthorizeInput(file, &ready, 16<<10) != nil || !ready.Observation.FreshAt(time.Now()) ||
		!reflect.DeepEqual(ready.Observation.Permit, installed.Installation.Permit) ||
		ready.Observation.ReceiptDigest != serveTestDigest([]byte(testJSON(t, installed))) ||
		ready.Observation.RulesDigest != installed.Installation.RulesDigest ||
		ready.Observation.ManagementDigest != installed.Installation.ManagementDigest {
		t.Fatal("the actual node did not bind native readiness to its durable receipt")
	}
	write := func(path string, accept bool) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "/tmp/switchyard", "record-opnsense-readiness", "--config", operator, "--observation", path)
		raw, err := cmd.CombinedOutput()
		if (err == nil) != accept || accept && !bytes.Equal(bytes.TrimSpace(raw), []byte(testJSON(t, ready))) ||
			!accept && !bytes.Contains(raw, []byte(domain.ErrOPNsenseReadiness.Error())) {
			t.Fatalf("recording native readiness returned %v (%s), expected valid=%t", err, raw, accept)
		}
	}
	key := prefix + "/opnsense-ready/" + base64.RawURLEncoding.EncodeToString([]byte(ready.Observation.Permit.AuthorityEpoch))
	read := func() int64 {
		t.Helper()
		row, err := intent.Get(ctx, key)
		if err != nil || len(row.Kvs) != 1 || row.Kvs[0].Lease != 0 ||
			!bytes.Equal(row.Kvs[0].Value, []byte(testJSON(t, ready))) {
			t.Fatalf("readiness record did not match the authenticated native bytes: %v", err)
		}
		return row.Kvs[0].ModRevision
	}
	bad := ready
	bad.Observation.RulesDigest = serveTestDigest([]byte("foreign-native-states"))
	badFile := filepath.Join(dir, "pf-readiness-tampered.json")
	writeServeTestJSON(t, badFile, bad)
	write(badFile, false)
	write(file, true)
	revision := read()
	write(file, true)
	if read() != revision {
		t.Fatal("exact replay extended or rewrote the readiness sample")
	}
	t.Logf("the formal OPNsense node signed fresh native and management observation for PlanHash %s, and the fenced writer pinned its exact receipt", ready.Observation.Permit.PlanHash)
	waitServeTestWithin(t, ctx, nil, 34*time.Second, "native readiness lifetime", func() bool {
		return !ready.Observation.FreshAt(time.Now())
	})
	write(file, false)
	if read() != revision {
		t.Fatal("stale native readiness modified its durable record")
	}
	t.Log("the fenced writer refused a genuinely expired replay while preserving the historical sample")
}

func verifyLiveOPNsenseObservation(t *testing.T, ctx context.Context, proof domain.SignedOPNsenseInstallation) {
	t.Helper()
	permit := proof.Installation.Permit
	expiry, err := time.Parse(time.RFC3339, permit.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	writeServeTestFile(t, "/tmp/pf-gateway-receipt-recorded", []byte("recorded\n"))
	waitServeTestWithin(t, ctx, nil, 50*time.Second, "actual OPNsense activation expiry", func() bool {
		return !time.Now().Before(expiry)
	})
	writeServeTestFile(t, "/tmp/pf-gateway-permit-expired", []byte("expired\n"))
	const resultPath = "/tmp/pf-gateway-current-observation.json"
	waitServeTestWithin(t, ctx, nil, 20*time.Second, "fresh native PF and management readback after expiry", func() bool {
		_, err := os.Stat(resultPath)
		return err == nil
	})
	var result struct {
		PlanHash       string `json:"planHash"`
		TargetRevision uint64 `json:"targetRevision"`
		OperationID    string `json:"operationId"`
		NodeFence      uint64 `json:"nodeFence"`
		RulesDigest    string `json:"activeRulesSha256"`
		Management     string `json:"managementPathSha256"`
	}
	if readAuthorizeInput(resultPath, &result, 16<<10) != nil ||
		result.PlanHash != permit.PlanHash || result.TargetRevision != permit.TargetRevision || result.OperationID != permit.OperationID ||
		result.NodeFence != permit.NodeFence || result.Management != proof.Installation.ManagementDigest ||
		len(result.RulesDigest) != 64 || result.RulesDigest == proof.Installation.RulesDigest {
		t.Fatal("live OPNsense readback did not bind the durable installation and the newly observed PF digest")
	}
	t.Logf("actual OPNsense readback after activation expiry verified native PF %s and management without modifying either authority or local configuration", result.RulesDigest)
}

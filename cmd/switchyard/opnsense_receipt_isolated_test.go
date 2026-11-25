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

	// A storage-level write that copies the right signed proof without the
	// same immutable history must not count as a successful native readback.
	if _, err := intent.Put(ctx, watermarkKey, string(raw)); err != nil {
		t.Fatal(err)
	}
	checkWork(second, v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_UNKNOWN, 0)
	t.Log("Work refused an isolated storage rewrite of a genuine proof without the matching atomic history")
}

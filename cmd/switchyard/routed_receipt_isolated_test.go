//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

func firstServeTestRoutedReceipt(t *testing.T, ctx context.Context, dir, operator string, config serveConfig,
	intent *clientv3.Client,
) domain.SignedRoutedInstallation {
	t.Helper()
	waitRoutedPreflight(t, ctx, "signed-first")
	first := readServeTestRoutedReceipt(t, "/tmp/routed-signed-first.json", 1)
	foreignSeed, err := os.ReadFile("/tmp/routed-foreign.seed")
	if err != nil || len(foreignSeed) != ed25519.SeedSize {
		t.Fatal("the second signer fixture is unavailable")
	}
	defer clear(foreignSeed)
	key := ed25519.NewKeyFromSeed(foreignSeed)
	defer clear(key)
	foreign, err := domain.SignRoutedInstallation(first.Installation, key)
	if err != nil {
		t.Fatal(err)
	}
	checkRecordedRoutedReceipt(t, ctx, dir, operator, foreign, false)
	tampered := first
	tampered.Installation.Permit.TenantID = "tenant-b"
	checkRecordedRoutedReceipt(t, ctx, dir, operator, tampered, false)

	// Separate operator processes can report the same confirmed operation
	// concurrently. Discard one output, as in a lost response.
	run := func(stdout io.Writer) *exec.Cmd {
		cmd := exec.CommandContext(ctx, "/tmp/switchyard", "record-routed-receipt", "--config", operator,
			"--receipt", "/tmp/routed-signed-first.json")
		cmd.Stdout = stdout
		return cmd
	}
	discarded := run(io.Discard)
	if err := discarded.Start(); err != nil {
		t.Fatal(err)
	}
	var other bytes.Buffer
	err = run(&other).Run()
	discardedErr := discarded.Wait()
	if err != nil || discardedErr != nil || json.Unmarshal(other.Bytes(), new(domain.SignedRoutedInstallation)) != nil {
		t.Fatalf("concurrent exact confirmation failed: %v, %v", err, discardedErr)
	}
	firstRevision := checkRoutedReceiptWatermark(t, ctx, config, intent, first, true)
	checkRecordedRoutedReceipt(t, ctx, dir, operator, first, true)
	if revision := checkRoutedReceiptWatermark(t, ctx, config, intent, first, true); revision != firstRevision {
		t.Fatal("exact replay rewrote an accepted receipt")
	}
	t.Log("real node signed an exact native readback; two operator processes confirmed it once, and exact retry recovered a discarded response")
	return first
}

func verifyServeTestRoutedReceipts(t *testing.T, ctx context.Context, dir, operator string, config serveConfig,
	intent *clientv3.Client, first domain.SignedRoutedInstallation,
) {
	t.Helper()
	second := readServeTestRoutedReceipt(t, "/tmp/routed-signed-second.json", 2)
	third := readServeTestRoutedReceipt(t, "/tmp/routed-signed-third.json", 3)
	checkRecordedRoutedReceipt(t, ctx, dir, operator, second, false)
	checkRecordedRoutedReceipt(t, ctx, dir, operator, third, true)
	lastRevision := checkRoutedReceiptWatermark(t, ctx, config, intent, third, true)
	oldRevision := checkRoutedReceiptWatermark(t, ctx, config, intent, first, false)
	if oldRevision >= lastRevision {
		t.Fatal("the stored latest and historical receipt revisions are inconsistent")
	}
	checkRecordedRoutedReceipt(t, ctx, dir, operator, first, true)
	if checkRoutedReceiptWatermark(t, ctx, config, intent, first, false) != oldRevision ||
		checkRoutedReceiptWatermark(t, ctx, config, intent, third, true) != lastRevision {
		t.Fatal("historical receipt replay rewrote a historical or latest watermark")
	}
	t.Log("central watermark advanced to the new installed revision, rejected a genuine but superseded unrecorded receipt, and kept exact historical replay read-only")
}

func readServeTestRoutedReceipt(t *testing.T, path string, revision uint64) domain.SignedRoutedInstallation {
	t.Helper()
	var receipt domain.SignedRoutedInstallation
	if readAuthorizeInput(path, &receipt, 16<<10) != nil || receipt.Installation.SchemaVersion != domain.RoutedReceiptVersion ||
		receipt.Installation.Permit.TargetRevision != revision || receipt.Installation.Permit.NodeFence != revision ||
		len(receipt.Signature) != 86 {
		t.Fatalf("no verified node output for revision %d", revision)
	}
	return receipt
}

func checkRecordedRoutedReceipt(t *testing.T, ctx context.Context, dir, operator string, receipt domain.SignedRoutedInstallation, accept bool) {
	t.Helper()
	path := filepath.Join(dir, "record-routed-receipt.json")
	writeServeTestJSON(t, path, receipt)
	output, err := exec.CommandContext(ctx, "/tmp/switchyard", "record-routed-receipt", "--config", operator, "--receipt", path).CombinedOutput()
	if (err == nil) != accept || !accept && !strings.Contains(string(output), domain.ErrRoutedReceipt.Error()) {
		t.Fatalf("routed receipt acceptance wanted %t, got %v (%s)", accept, err, output)
	}
	if accept && !bytes.Equal(bytes.TrimSpace(output), []byte(testJSON(t, receipt))) {
		t.Fatal("the record command returned a different receipt")
	}
}

func checkRoutedReceiptWatermark(t *testing.T, ctx context.Context, config serveConfig, intent *clientv3.Client,
	receipt domain.SignedRoutedInstallation, latest bool,
) int64 {
	t.Helper()
	encode := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	p := receipt.Installation.Permit
	tenant := config.ETCD.Root + "/tenants/" + encode(p.TenantID)
	history := tenant + "/routed-receipts/" + encode(p.OperationID)
	watermark := tenant + "/nodes/" + encode(p.NodeID) + "/namespaces/" + encode(p.NamespaceID) + "/routed-confirmed"
	result, err := intent.Txn(ctx).Then(clientv3.OpGet(history), clientv3.OpGet(watermark)).Commit()
	if err != nil || len(result.Responses) != 2 {
		t.Fatalf("could not inspect the durable receipt and watermark: %v", err)
	}
	row, current := result.Responses[0].GetResponseRange().Kvs, result.Responses[1].GetResponseRange().Kvs
	if len(row) != 1 || len(current) != 1 || row[0].Lease != 0 || current[0].Lease != 0 ||
		row[0].CreateRevision != row[0].ModRevision || string(row[0].Value) != testJSON(t, receipt) ||
		(latest && (current[0].ModRevision != row[0].ModRevision || !bytes.Equal(current[0].Value, row[0].Value))) ||
		(!latest && current[0].ModRevision <= row[0].ModRevision) {
		t.Fatal("the actual durable receipt or latest watermark did not match")
	}
	return row[0].ModRevision
}

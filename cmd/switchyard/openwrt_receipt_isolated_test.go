//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

var openWrtReceiptFixtureScope = domain.NodeRecoveryScope{TenantID: "tenant-a", NodeID: "node-1", NamespaceID: "namespace-1"}

const openWrtGuestProof = "/tmp/swy-openwrt-proof.json"
const openWrtGuestReport = "/tmp/swy-openwrt-report"
const openWrtGuestReported = "/tmp/swy-openwrt-reported"

func openWrtReceiptFixture(mode string) bool {
	profile := os.Getenv("SWITCHYARD_OPENWRT_TEST_APPLY")
	return mode == openWrtLiveServeMode && (profile == "signed-receipt" || profile == "successor" || profile == "routed-lease")
}

func verifyOpenWrtNativeReceipt(t *testing.T, ctx context.Context, dir string, intent *clientv3.Client,
	first, second *http.Client, query, key string, permit domain.InitialBlockPermit, seed []byte,
) {
	t.Helper()
	checkWork := func(phase v1.RoutedInstallationPhase, revision uint64) {
		t.Helper()
		for _, client := range []*http.Client{first, second} {
			code, raw := serveTestRequest(t, ctx, client, http.MethodGet, "/v1/commit-work"+query, nil, false)
			var result v1.GetCommitWorkResponse
			if code != http.StatusOK || protojson.Unmarshal(raw, &result) != nil {
				t.Fatalf("cannot read OpenWrt Work: %d %s", code, raw)
			}
			state := result.GetRoutedInstallation()
			nodes := state.GetNodes()
			if state.GetPhase() != phase || state.GetDesiredRevision() != permit.TargetRevision || len(nodes) != 1 ||
				nodes[0].GetNodeId() != permit.NodeID || nodes[0].GetNamespaceId() != permit.NamespaceID || nodes[0].GetPhase() != phase ||
				nodes[0].GetConfirmedRevision() != revision || (len(nodes[0].GetObservedDigest()) == 64) != (revision != 0) {
				t.Fatalf("OpenWrt Work should report phase %v, revision %d: %s", phase, revision, raw)
			}
		}
	}
	const awaiting = v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_AWAITING_CONFIRMATION
	checkWork(awaiting, 0)
	waitServeTestWithin(t, ctx, nil, 45*time.Second, "actual guest signature for the native OpenWrt installation", func() bool {
		_, err := os.Stat(openWrtGuestProof)
		return err == nil
	})
	checkWork(awaiting, 0)
	var proof domain.SignedOpenWrtBlockInstallation
	signingKey := ed25519.NewKeyFromSeed(seed)
	defer clear(signingKey)
	signer := domain.NodeRecoverySigner{Scope: openWrtReceiptFixtureScope,
		PublicKey: base64.RawURLEncoding.EncodeToString(signingKey.Public().(ed25519.PublicKey))}
	if readAuthorizeInput(openWrtGuestProof, &proof, 16<<10) != nil || proof.Installation.Permit != permit ||
		proof.Verify(proof.Installation.AuthorityID, signer) != nil {
		t.Fatal("the native OpenWrt guest did not sign its exact scoped permit")
	}
	var endpoint nodeReceiptEndpoint
	if err := readAuthorizeInput(filepath.Join(openWrtGuestDir, "work-assigned.json"), &endpoint, 128<<10); err != nil {
		t.Fatal(err)
	}
	endpoint.Address = pfReceiptFirst
	reportConfig := filepath.Join(dir, "openwrt-report.json")
	writeServeTestJSON(t, reportConfig, endpoint)
	for _, edit := range []func(*domain.OpenWrtBlockInstallation){
		func(i *domain.OpenWrtBlockInstallation) { i.DefinitionsDigest = strings.Repeat("0", 64) },
		func(i *domain.OpenWrtBlockInstallation) { i.AuthorityGeneration++ },
		func(i *domain.OpenWrtBlockInstallation) {
			i.Permit.ExpiresAt = time.Now().Add(-time.Second).UTC().Format(time.RFC3339)
		},
	} {
		modified := proof.Installation
		edit(&modified)
		signed, err := domain.SignOpenWrtBlockInstallation(modified, signingKey)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "openwrt-modified-proof.json")
		writeServeTestJSON(t, path, signed)
		out, err := exec.CommandContext(ctx, "/tmp/switchyard", "node-openwrt-report", "--config", reportConfig, "--receipt", path).CombinedOutput()
		if err == nil || !bytes.Contains(out, []byte("code = FailedPrecondition")) {
			t.Fatalf("formal ingress did not reject a signed but invalid OpenWrt observation: %v %s", err, out)
		}
	}
	checkWork(awaiting, 0)
	writeServeTestFile(t, openWrtGuestReport, []byte("report\n"))
	waitServeTestWithin(t, ctx, nil, 28*time.Second, "actual OpenWrt reports across both Work replicas", func() bool {
		_, err := os.Stat(openWrtGuestReported)
		return err == nil
	})
	const confirmed = v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED
	checkWork(confirmed, permit.TargetRevision)
	history := key + "-receipt/" + base64.RawURLEncoding.EncodeToString([]byte(permit.OperationID))
	watermark := key + "-confirmed"
	rows, err := intent.Txn(ctx).Then(clientv3.OpGet(history), clientv3.OpGet(watermark)).Commit()
	if err != nil || len(rows.Responses) != 2 {
		t.Fatalf("failed to check durable OpenWrt confirmation: %v", err)
	}
	h, w := rows.Responses[0].GetResponseRange().Kvs, rows.Responses[1].GetResponseRange().Kvs
	exact := []byte(testJSON(t, proof))
	if len(h) != 1 || len(w) != 1 || h[0].CreateRevision != h[0].ModRevision || w[0].CreateRevision != h[0].ModRevision ||
		w[0].ModRevision != h[0].ModRevision || !bytes.Equal(h[0].Value, exact) || !bytes.Equal(w[0].Value, exact) {
		t.Fatal("OpenWrt did not publish and replay the exact atomic Work confirmation")
	}
	if profile := os.Getenv("SWITCHYARD_OPENWRT_TEST_APPLY"); profile == "successor" || profile == "routed-lease" {
		return
	}
	// A rewrite using the original bytes loses the binding to the atomic transaction.
	if _, err := intent.Put(ctx, watermark, string(exact)); err != nil {
		t.Fatal(err)
	}
	checkWork(v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_UNKNOWN, 0)
	t.Log("native OpenWrt reported its exact signed fw4 installation to both shipped mTLS Work replicas; invalid proof and wrong credentials were refused; a rewritten waterline was unknown")
}

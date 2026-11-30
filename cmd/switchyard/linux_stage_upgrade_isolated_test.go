//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// Native Linux replacement through actual Work/mTLS/etcd. The independent PF
// scope deliberately remains uninstalled; this is not a mixed native claim.
func verifyLinuxStageRevisions(t *testing.T, ctx context.Context, dir string, config serveConfig, store *clientv3.Client,
	first, second *http.Client, inputs domain.CompilationInputs, original []byte, previous domain.RouteStageRelease,
	replicas routedSchedulingReplicas, key ed25519.PrivateKey, run func(string, any, any),
) {
	t.Helper()
	root := mixedStagePrefix(config.ETCD.Root, mixedLinuxScope)
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	read := func(path string) []byte {
		t.Helper()
		rows, err := store.Get(ctx, path)
		if err != nil || len(rows.Kvs) != 1 {
			t.Fatalf("read native version record %s: %v", path, err)
		}
		return bytes.Clone(rows.Kvs[0].Value)
	}
	retained := map[string][]byte{}
	remember := func() {
		t.Helper()
		rows, err := store.Get(ctx, root+"receipts/", clientv3.WithPrefix())
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range rows.Kvs {
			retained[string(row.Key)] = bytes.Clone(row.Value)
		}
	}
	remember()
	var policy map[string]json.RawMessage
	var rules []map[string]json.RawMessage
	if json.Unmarshal(original, &policy) != nil || json.Unmarshal(policy["rules"], &rules) != nil || len(rules) != 2 {
		t.Fatal("missing original policy")
	}
	var match map[string]json.RawMessage
	if json.Unmarshal(rules[0]["match"], &match) != nil {
		t.Fatal("invalid Linux policy")
	}
	match["sources"] = json.RawMessage(`["2001:db8:1::2/128"]`)
	rules[0]["match"] = json.RawMessage(testJSON(t, match))
	policy["rules"] = json.RawMessage(testJSON(t, rules))
	changed := []byte(testJSON(t, policy))
	originalInventory := bytes.Clone(inputs.Inventory.Content)
	for _, candidate := range [][]byte{changed, original} {
		version := previous.Revision + 1
		label := strconv.FormatUint(version, 10)
		inputs.Inventory.Content = bytes.Clone(originalInventory)
		if version == 2 {
			var inventory map[string]json.RawMessage
			var local map[string]json.RawMessage
			var witnesses []json.RawMessage
			if json.Unmarshal(originalInventory, &inventory) != nil || json.Unmarshal(inventory["linux"], &local) != nil ||
				json.Unmarshal(local["witnesses"], &witnesses) != nil || len(witnesses) != 2 {
				t.Fatal("missing dual-stack original witnesses")
			}
			// This compiler accepts witnesses for selected routed pairs only.
			var selected []json.RawMessage
			for _, raw := range witnesses {
				var witness struct{ Path domain.PathWitnessInput }
				if json.Unmarshal(raw, &witness) != nil {
					t.Fatal("invalid original witness")
				}
				if witness.Path.Trace.Family == domain.PathIPv6 {
					selected = append(selected, raw)
				}
			}
			if len(selected) != 1 {
				t.Fatal("missing unchanged IPv6 witness")
			}
			local["witnesses"] = json.RawMessage(testJSON(t, selected))
			inventory["linux"] = json.RawMessage(testJSON(t, local))
			inputs.Inventory.Content = []byte(testJSON(t, inventory))
		}
		inputs.Inventory.Digest = serveTestDigest(inputs.Inventory.Content)
		waitLinuxStageMarker(t, ctx, "upgrade-"+label+"-snapshot", 20*time.Second)
		var linux json.RawMessage
		var capabilities map[string]json.RawMessage
		if readAuthorizeInput("/tmp/linux-upgrade-"+label+"-capabilities.json", &linux, 120<<10) != nil || json.Unmarshal(inputs.Capabilities.Content, &capabilities) != nil {
			t.Fatal("missing native replacement base")
		}
		capabilities["linux"] = linux
		inputs.Capabilities.Content = []byte(testJSON(t, capabilities))
		inputs.Capabilities.Digest = serveTestDigest(inputs.Capabilities.Content)
		inputs.Generation++
		registerServeCompilationInputs(t, ctx, dir, config, inputs)
		request := map[string]any{"tenantId": inputs.TenantID, "resourceId": inputs.ResourceID, "expectedRevision": strconv.FormatUint(previous.Revision, 10), "candidate": candidate}
		code, raw := serveTestRequest(t, ctx, first, http.MethodPost, "/v1/intent:preview", []byte(testJSON(t, request)), true)
		var preview v1.PreviewIntentResponse
		if code != http.StatusOK || protojson.Unmarshal(raw, &preview) != nil {
			t.Fatalf("native successor preview: %d %s", code, raw)
		}
		delete(request, "candidate")
		request["intentJson"], request["planHash"] = candidate, preview.PlanHash
		request["requestId"], request["idempotencyKey"] = "linux-stage-version-"+label, "linux-stage-version-"+label
		code, raw = serveTestRequest(t, ctx, second, http.MethodPost, "/v1/intent:submit", []byte(testJSON(t, request)), true)
		var commit v1.SubmitIntentResponse
		if code != http.StatusOK || protojson.Unmarshal(raw, &commit) != nil || commit.Revision != version {
			t.Fatalf("native successor commit: %d %s", code, raw)
		}
		query := "?tenantId=tenant-a&resourceId=policy&workId=" + commit.WorkId
		code, raw = serveTestRequest(t, ctx, first, http.MethodGet, "/v1/commit-work/artifact"+query, nil, false)
		var artifact v1.GetCommitWorkArtifactResponse
		if code != http.StatusOK || protojson.Unmarshal(raw, &artifact) != nil || artifact.PlanHash != preview.PlanHash {
			t.Fatal("missing native successor artifact")
		}
		release := domain.RouteStageRelease{ResourceID: inputs.ResourceID, WorkID: commit.WorkId, Revision: version, InputGeneration: inputs.Generation, PlanHash: preview.PlanHash, ArtifactDigest: artifact.ArtifactDigest}
		watermark := read(root + "activated")
		var predecessor domain.SignedRouteStageReceipt
		if json.Unmarshal(watermark, &predecessor) != nil {
			t.Fatal("invalid confirmed predecessor")
		}
		var assignment domain.RouteStageAssignment
		run("assign-route-stages", routeStageAssignRequest{mixedLinuxScope, string(compiler.RoutePlatformLinux), release}, &assignment)
		signer := domain.NodeRecoverySigner{Scope: mixedLinuxScope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
		if assignment.Fence != version || assignment.VerifyPredecessor(predecessor, signer) != nil {
			t.Fatal("native successor lost its signed predecessor")
		}
		base := filepath.Join(linuxStageFixture, "upgrade-"+label)
		if err := os.Mkdir(base, 0700); err != nil {
			t.Fatal(err)
		}
		for _, entry := range []struct {
			stage domain.NativeStage
			file  string
		}{{domain.PrepareEgress, "egress"}, {domain.PrepareReturn, "return"}, {domain.ProtectIngress, "protect"}} {
			var permit domain.RouteStagePermit
			run("issue-route-stage", routeStageIssueRequest{assignment, entry.stage, "linux-upgrade-" + label + "-" + entry.file, 90}, &permit)
			writeServeTestJSON(t, filepath.Join(base, entry.file+"-permit.json"), permit)
		}
		writeServeTestFile(t, "/tmp/linux-stage-upgrade-"+label+"-prepare", []byte("prepare\n"))
		waitLinuxStageMarker(t, ctx, "upgrade-"+label+"-prepared", 18*time.Second)
		if !bytes.Equal(read(root+"activated"), watermark) {
			t.Fatal("protection advanced the installed waterline")
		}
		var activate domain.RouteStagePermit
		lifetime := uint32(45)
		if version == 2 {
			lifetime = 14
		}
		run("issue-route-stage", routeStageIssueRequest{assignment, domain.ActivateIngress, "linux-upgrade-" + label + "-activate", lifetime}, &activate)
		writeServeTestJSON(t, filepath.Join(base, "activate-permit.json"), activate)
		writeServeTestFile(t, "/tmp/linux-stage-upgrade-"+label+"-activate", []byte("activate\n"))
		if version == 2 {
			waitLinuxStageMarker(t, ctx, "upgrade-2-killed", 14*time.Second)
			if !bytes.Equal(read(root+"activated"), watermark) {
				t.Fatal("unacknowledged successor advanced native confirmation")
			}
			for _, process := range replicas.processes {
				if err := process.Kill(); err != nil {
					t.Fatal(err)
				}
			}
			for _, process := range replicas.processes {
				select {
				case <-process.done:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			writeServeTestFile(t, "/tmp/linux-stage-upgrade-2-offline", []byte("offline\n"))
			expiry, _ := time.Parse(time.RFC3339Nano, activate.ExpiresAt)
			if !time.Now().Before(expiry) {
				t.Fatal("offline test must begin before expiry")
			}
			timer := time.NewTimer(time.Until(expiry) + 100*time.Millisecond)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				t.Fatal(ctx.Err())
			}
			writeServeTestFile(t, "/tmp/linux-stage-upgrade-2-expired", []byte("expired\n"))
			waitLinuxStageMarker(t, ctx, "upgrade-2-restored", 12*time.Second)
			if !bytes.Equal(read(root+"activated"), watermark) {
				t.Fatal("local compensation fabricated an installation receipt")
			}
			for i, replica := range replicas.configs {
				startServeTestReplica(t, ctx, dir, replica, replicas.addresses[i])
			}
			writeServeTestFile(t, "/tmp/linux-stage-upgrade-2-authority", []byte("online\n"))
			waitLinuxStageMarker(t, ctx, "upgrade-2-refreshed", 12*time.Second)
			var retry domain.RouteStagePermit
			run("issue-route-stage", routeStageIssueRequest{assignment, domain.ActivateIngress, "linux-upgrade-2-retry", 45}, &retry)
			if retry.AttemptFence <= activate.AttemptFence || retry.Assignment != assignment || retry.Target != activate.Target {
				t.Fatal("retry failed to advance the exact native attempt")
			}
			activate = retry
			writeServeTestJSON(t, filepath.Join(base, "retry-permit.json"), retry)
			writeServeTestFile(t, "/tmp/linux-stage-upgrade-2-retry", []byte("retry\n"))
		}
		waitLinuxStageMarker(t, ctx, "upgrade-"+label+"-installed", 18*time.Second)
		var receipt domain.SignedRouteStageReceipt
		if json.Unmarshal(read(root+"activated"), &receipt) != nil || receipt.Verify(activate, signer) != nil ||
			!bytes.Equal(read(root+"receipts/"+enc(activate.OperationID)), []byte(testJSON(t, receipt))) {
			t.Fatal("successor waterline differs from the exact native receipt")
		}
		for _, browser := range []*http.Client{first, second} {
			code, raw := serveTestRequest(t, ctx, browser, http.MethodGet, "/v1/commit-work"+query, nil, false)
			var work v1.GetCommitWorkResponse
			if code != http.StatusOK || protojson.Unmarshal(raw, &work) != nil || work.GetRoutedInstallation().GetPhase() != v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_PARTIAL {
				t.Fatalf("native successor Work: %d %s", code, raw)
			}
			for _, node := range work.GetRoutedInstallation().GetNodes() {
				if node.NodeId == mixedLinuxScope.NodeID && node.GetConfirmedRevision() != version {
					t.Fatal("native successor Work lost its confirmed revision")
				}
			}
		}
		for path, value := range retained {
			if !bytes.Equal(read(path), value) {
				t.Fatal("native upgrade mutated a previous signed receipt")
			}
		}
		remember()
		previous = release
	}
	t.Log("real Linux stages installed versions 1→2→3 (new forward copy of the original intent); the killed second activation recovered offline at expiry, retried at a higher attempt fence, retained old signatures and preserved partial Work across both mTLS replicas; PF remains uninstalled")
}

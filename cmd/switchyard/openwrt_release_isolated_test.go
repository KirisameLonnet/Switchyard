//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

const openWrtBlockServeMode = "serve-openwrt-block"
const openWrtLiveServeMode = "serve-openwrt-node"

func openWrtServeMode(mode string) bool {
	return mode == openWrtBlockServeMode || mode == openWrtLiveServeMode
}

func serveTestOpenWrtBlockRelease(t *testing.T, ctx context.Context, dir string, config serveConfig,
	intentStore, authorityStore *clientv3.Client, first, second *http.Client, signingSeed []byte, stageReport func(string), resource string,
) {
	t.Helper()
	const tenant, node, namespace = "tenant-a", "node-1", "namespace-1"
	files := openWrtCompileFixtureFiles()
	live := os.Getenv("SWITCHYARD_SERVE_TEST_MODE") == openWrtLiveServeMode || finalTopologyFixture()
	if live {
		stageOpenWrtGuest(t, ctx, dir, config, domain.NodeRecoveryScope{TenantID: tenant, NodeID: node, NamespaceID: namespace}, files, signingSeed, stageReport)
	}
	snapshot := func(kind domain.SnapshotKind, text string) domain.Snapshot {
		return domain.Snapshot{Kind: kind, Version: "fixture-1", Content: []byte(text), Digest: serveTestDigest([]byte(text))}
	}
	inputs := domain.CompilationInputs{TenantID: tenant, ResourceID: resource, Generation: 1,
		Inventory:    snapshot(domain.SnapshotInventory, files["inventory"]),
		Capabilities: snapshot(domain.SnapshotCapabilities, files["capabilities"]),
		Sources:      snapshot(domain.SnapshotSources, files["rule-sources"])}
	registerServeCompilationInputs(t, ctx, dir, config, inputs)
	intent := base64.StdEncoding.EncodeToString([]byte(files["intent"]))
	preview := func(client *http.Client, id string, want int) string {
		t.Helper()
		body := []byte(testJSON(t, map[string]any{"tenantId": id, "resourceId": resource, "createIfAbsent": true, "candidate": intent}))
		code, raw := serveTestRequest(t, ctx, client, http.MethodPost, "/v1/intent:preview", body, true)
		if code != want {
			t.Fatalf("production preview returned %d, expected %d: %s", code, want, raw)
		}
		if code != http.StatusOK {
			return ""
		}
		var result v1.PreviewIntentResponse
		if protojson.Unmarshal(raw, &result) != nil || len(result.PlanHash) != 64 {
			t.Fatalf("invalid OpenWrt preview: %s", raw)
		}
		return result.PlanHash
	}
	preview(second, "tenant-b", http.StatusForbidden)
	hash := preview(first, tenant, http.StatusOK)
	if preview(second, tenant, http.StatusOK) != hash {
		t.Fatal("the official replicas disagree about PlanHash")
	}
	body := []byte(testJSON(t, map[string]any{"tenantId": tenant, "resourceId": resource, "createIfAbsent": true,
		"requestId": "openwrt-first", "idempotencyKey": "openwrt-first", "intentJson": intent, "planHash": hash}))
	code, data := serveTestRequest(t, ctx, second, http.MethodPost, "/v1/intent:submit", body, true)
	var published v1.SubmitIntentResponse
	if code != http.StatusOK || protojson.Unmarshal(data, &published) != nil || published.Revision != 1 || published.WorkId == "" {
		t.Fatalf("formal OpenWrt commit returned %d: %s", code, data)
	}
	query := "?tenantId=" + tenant + "&resourceId=" + resource + "&workId=" + published.WorkId
	code, raw := serveTestRequest(t, ctx, first, http.MethodGet, "/v1/commit-work/artifact"+query, nil, false)
	var artifact v1.GetCommitWorkArtifactResponse
	if code != http.StatusOK || protojson.Unmarshal(raw, &artifact) != nil || artifact.PlanHash != hash ||
		artifact.ArtifactDigest != serveTestDigest(artifact.Artifact) {
		t.Fatalf("OpenWrt artifact download returned %d: %s", code, raw)
	}
	projected, err := compiler.ProjectOpenWrtBlockArtifact(artifact.Artifact, tenant, node, namespace, hash)
	if err != nil {
		t.Fatal(err)
	}
	p := domain.InitialBlockPermit{TenantID: tenant, NodeID: node, NamespaceID: namespace, OperationID: "openwrt-issue",
		LeaseID: projected.Plan.Program.Lease.LeaseID, Epoch: config.Recovery.Epoch, PlanHash: hash, ReleaseResourceID: resource,
		ReleaseWorkID: published.WorkId, TargetRevision: 1, InputGeneration: 1, ArtifactDigest: artifact.ArtifactDigest,
		Platform: domain.InitialBlockOpenWrtFW4, ExpiresAt: time.Now().Add(2 * time.Minute).UTC().Format(time.RFC3339)}
	encode := base64.RawURLEncoding.EncodeToString
	base := config.ETCD.Root + "/tenants/" + encode([]byte(tenant))
	key := base + "/nodes/" + encode([]byte(node)) + "/namespaces/" + encode([]byte(namespace)) + "/initial-block"
	operation := base + "/block-operations/" + encode([]byte(p.OperationID))
	pointer := base + "/resources/" + encode([]byte(resource)) + "/current"
	if finalTopologyFixture() {
		extendFinalTopologyACL(t, ctx, intentStore, key, operation, key+"-artifact", pointer, pointer+"-compilation-inputs-generation")
	} else {
		serveTestNodeACL(t, ctx, authorityStore, "recovery", config.Recovery.HeadKey, config.Recovery.HeadKey+"/epochs/"+encode([]byte(config.Recovery.Epoch)))
		serveTestNodeACL(t, ctx, intentStore, "intent", config.ETCD.Root+"/authority/writer-head", key, operation, key+"-artifact",
			pointer, pointer+"-compilation-inputs-generation")
	}
	operator := filepath.Join(dir, "compilation-operator.json")
	permitFile := filepath.Join(dir, "openwrt-permit.json")
	issue := func(permit domain.InitialBlockPermit, allow bool) {
		t.Helper()
		writeServeTestJSON(t, permitFile, permit)
		data, err := exec.CommandContext(ctx, "/tmp/switchyard", "authorize-block", "--config", operator, "--permit", permitFile).CombinedOutput()
		if (err == nil) != allow {
			t.Fatalf("OpenWrt permit result %v, allowed=%v: %s", err, allow, data)
		}
	}
	foreign := p
	foreign.LeaseID = "foreign"
	issue(foreign, false)
	stale := p
	stale.InputGeneration++
	issue(stale, false)
	expired := p
	expired.ExpiresAt = time.Now().Add(-time.Second).UTC().Format(time.RFC3339)
	issue(expired, false)
	legacy := p
	legacy.Platform, legacy.InputGeneration = "", 0
	issue(legacy, false)
	issue(p, true)
	issue(p, true)
	if live {
		awaitReport := func() {}
		var routedQuery string
		if stageReport != nil {
			awaitReport = func() {
				verifyOpenWrtNativeReceipt(t, ctx, dir, intentStore, first, second, query, key, p, signingSeed)
				if os.Getenv("SWITCHYARD_OPENWRT_TEST_APPLY") == "routed-lease" {
					routedQuery = verifyOpenWrtRoutedPublication(t, ctx, dir, config, intentStore, first, second, inputs, p, key, signingSeed)
				}
			}
		}
		verifyOpenWrtLiveApplication(t, ctx, p, awaitReport)
		if routedQuery != "" {
			rebooted := os.Getenv("SWITCHYARD_OPENWRT_ROUTED_REBOOT") == "1"
			verifyOpenWrtRoutedWork(t, ctx, first, second, routedQuery, p, !rebooted)
			if rebooted {
				var recovery struct {
					Phase   string `json:"phase"`
					OldBoot string `json:"oldBoot"`
					NewBoot string `json:"newBoot"`
				}
				if readAuthorizeInput("/tmp/swy-openwrt-routed-reboot.json", &recovery, 8<<10) != nil || recovery.Phase != "restored" ||
					len(recovery.OldBoot) != 36 || len(recovery.NewBoot) != 36 || recovery.OldBoot == recovery.NewBoot {
					t.Fatal("the pending OpenWrt routed batch did not restore across an actual reboot")
				}
				t.Log("OpenWrt procd restored the signed blocker after a real reboot of the applied but unconfirmed routed Work; both replicas retained revision 1")
			}
			return
		}
		if os.Getenv("SWITCHYARD_OPENWRT_TEST_APPLY") == "successor" {
			verifyOpenWrtSuccessors(t, ctx, dir, config, intentStore, first, second, inputs, files, p, key, issue)
			return
		}
	}
	reader := nodeOpenWrtConfig{Authority: blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery},
		Scope: domain.NodeRecoveryScope{TenantID: tenant, NodeID: node, NamespaceID: namespace}, OperationID: p.OperationID,
		Lease: projected.Plan.Program.Lease}
	reader.Authority.Intent.CertFile, reader.Authority.Intent.KeyFile = filepath.Join(dir, "intent-node.pem"), filepath.Join(dir, "intent-node-key.pem")
	reader.Authority.Recovery.ETCD.CertFile = filepath.Join(dir, "recovery-node.pem")
	reader.Authority.Recovery.ETCD.KeyFile = filepath.Join(dir, "recovery-node-key.pem")
	readerFile := filepath.Join(dir, "openwrt-node.json")
	claim := func(config nodeOpenWrtConfig, allow bool) {
		t.Helper()
		writeServeTestJSON(t, readerFile, config)
		var stderr bytes.Buffer
		cmd := exec.CommandContext(ctx, "/tmp/switchyard", "node-openwrt-plan", "--config", readerFile)
		cmd.Stderr = &stderr
		raw, err := cmd.Output()
		if (err == nil) != allow || !allow && len(raw) != 0 {
			t.Fatalf("OpenWrt scoped claim result %v, allowed=%v: %s", err, allow, stderr.String())
		}
		if allow {
			var result nodeOpenWrtAssignment
			if json.Unmarshal(raw, &result) != nil || result.Permit != p || result.Artifact.Plan.Program.Lease != reader.Lease ||
				len(result.Artifact.Plan.Program.SourcePrefixes) != 2 || result.Artifact.Plan.NodeID != node {
				t.Fatalf("scoped claim changed the exact authorized program: %s", raw)
			}
		}
	}
	claim(reader, true)
	wrongNetwork := reader
	wrongNetwork.Lease.NetworkInterface = "foreign"
	claim(wrongNetwork, false)
	wrongScope := reader
	wrongScope.Scope.NamespaceID = "foreign"
	claim(wrongScope, false)
	unknown := reader
	unknown.OperationID = "unknown"
	claim(unknown, false)
	inputs.Generation++
	inputs.Capabilities.Version = "fixture-2"
	registerServeCompilationInputs(t, ctx, dir, config, inputs)
	claim(reader, false)
	issue(p, false)
	code, data = serveTestRequest(t, ctx, second, http.MethodGet, "/v1/commit-work/artifact"+query, nil, false)
	if code != http.StatusOK || !bytes.Contains(data, []byte(hash)) {
		t.Fatalf("generation change broke original immutable artifact: %d %s", code, data)
	}
	t.Logf("official dual replicas published OpenWrt PlanHash %s, exact mTLS scope could claim a projection without full release ACL, and changed inputs revoked claim and issuance while preserving history", hash)
}

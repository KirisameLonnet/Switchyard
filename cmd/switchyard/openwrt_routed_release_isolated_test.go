//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func verifyOpenWrtRoutedPublication(t *testing.T, ctx context.Context, dir string, config serveConfig, intentStore *clientv3.Client,
	first, second *http.Client, inputs domain.CompilationInputs, prior domain.InitialBlockPermit, key string,
) string {
	t.Helper()
	const observation = "/tmp/swy-openwrt-routed-preparation.json"
	waitServeTestWithin(t, ctx, nil, 24*time.Second, "actual OpenWrt route preflight", func() bool {
		_, err := os.Stat(observation)
		return err == nil
	})
	var preparation domain.OpenWrtRoutedPreparation
	if err := readAuthorizeInput(observation, &preparation, 256<<10); err != nil {
		t.Fatal(err)
	}
	confirmed, err := intentStore.Get(ctx, key+"-confirmed")
	if err != nil || len(confirmed.Kvs) != 1 {
		t.Fatalf("missing signed predecessor: %v", err)
	}
	var proof domain.SignedOpenWrtBlockInstallation
	if json.Unmarshal(confirmed.Kvs[0].Value, &proof) != nil || proof.Installation.DefinitionsDigest != preparation.Expected.DefinitionsDigest {
		t.Fatal("registering the classifier attachment changed the exact signed blocking definitions")
	}
	capability := compiler.OpenWrtRoutedCapability{
		NodeID: prior.NodeID, NamespaceID: prior.NamespaceID, OwnerTenant: prior.TenantID, System: "25.12.6", Target: "x86/64",
		EgressID: "probe-egress", PreviousReceiptDigest: serveTestDigest(confirmed.Kvs[0].Value), Preparation: preparation,
	}
	register := func(capability compiler.OpenWrtRoutedCapability) {
		content := []byte(testJSON(t, map[string]any{"schemaVersion": compiler.OpenWrtRoutedCapabilitiesSchema, "node": capability}))
		inputs.Generation++
		inputs.Capabilities = domain.Snapshot{Kind: domain.SnapshotCapabilities, Version: "routed-fixture-" + strconv.FormatUint(inputs.Generation, 10),
			Content: content, Digest: serveTestDigest(content)}
		registerServeCompilationInputs(t, ctx, dir, config, inputs)
	}
	const intent = `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[
		{"id":"isolated-pairs","order":10,"match":{"sources":["10.0.0.42/32","2001:db8:1::42/128"],"destinations":["203.0.113.20/32","2001:db8:99::20/128"]},"action":{"kind":"route","egress":"probe-egress"}}]}`
	encode := base64.StdEncoding.EncodeToString
	cas := strconv.FormatUint(prior.TargetRevision, 10)
	preview := func(client *http.Client, candidate string) (int, []byte) {
		body := []byte(testJSON(t, map[string]any{"tenantId": prior.TenantID, "resourceId": prior.ReleaseResourceID, "expectedRevision": cas, "candidate": encode([]byte(candidate))}))
		return serveTestRequest(t, ctx, client, http.MethodPost, "/v1/intent:preview", body, true)
	}
	wrong := capability
	wrong.PreviousReceiptDigest = strings.Repeat("0", 64)
	register(wrong)
	if code, raw := preview(first, intent); code != http.StatusConflict {
		t.Fatalf("a mismatched signed OpenWrt predecessor had an unexpected preview outcome: %d %s", code, raw)
	}
	register(capability)
	broader := strings.Replace(intent, "203.0.113.20/32", "203.0.113.0/24", 1)
	if code, raw := preview(second, broader); code < 400 || code >= 500 || !strings.Contains(string(raw), "unsupported-capability") {
		t.Fatalf("a broader unverified OpenWrt route had an unexpected preview outcome: %d %s", code, raw)
	}
	var planHash string
	for _, client := range []*http.Client{first, second} {
		code, raw := preview(client, intent)
		var response v1.PreviewIntentResponse
		if code != http.StatusOK || protojson.Unmarshal(raw, &response) != nil || len(response.PlanHash) != 64 || planHash != "" && planHash != response.PlanHash {
			t.Fatalf("OpenWrt routed preview disagreed with the frozen native inputs: %d %s", code, raw)
		}
		planHash = response.PlanHash
	}
	body := []byte(testJSON(t, map[string]any{"tenantId": prior.TenantID, "resourceId": prior.ReleaseResourceID, "expectedRevision": cas,
		"requestId": "openwrt-routed-plan", "idempotencyKey": "openwrt-routed-plan", "intentJson": encode([]byte(intent)), "planHash": planHash}))
	code, raw := serveTestRequest(t, ctx, second, http.MethodPost, "/v1/intent:submit", body, true)
	var published v1.SubmitIntentResponse
	if code != http.StatusOK || protojson.Unmarshal(raw, &published) != nil || published.Revision != prior.TargetRevision+1 || published.WorkId == "" {
		t.Fatalf("routed Work publication failed: %d %s", code, raw)
	}
	query := "?tenantId=" + prior.TenantID + "&resourceId=" + prior.ReleaseResourceID + "&workId=" + published.WorkId
	code, raw = serveTestRequest(t, ctx, first, http.MethodGet, "/v1/commit-work/artifact"+query, nil, false)
	var artifact v1.GetCommitWorkArtifactResponse
	if code != http.StatusOK || protojson.Unmarshal(raw, &artifact) != nil || artifact.ArtifactDigest != serveTestDigest(artifact.Artifact) {
		t.Fatalf("routed Work artifact read failed: %d %s", code, raw)
	}
	release, err := compiler.VerifyOpenWrtRoutedRelease(artifact.Artifact, prior.TenantID, planHash)
	if err != nil || release.NativePlan.Capability.PreviousReceiptDigest != serveTestDigest(confirmed.Kvs[0].Value) ||
		release.NativePlan.Capability.Preparation.RoutingDigest != preparation.RoutingDigest {
		t.Fatalf("routed Work did not bind the exact native path and signed predecessor: %v", err)
	}
	verifyOpenWrtRoutedAssignment(t, ctx, dir, config, intentStore, prior, key, &published, &artifact, inputs.Generation, preparation.Program.Lease)
	verifyOpenWrtRoutedAwaiting(t, ctx, first, second, query, prior)
	writeServeTestFile(t, "/tmp/swy-openwrt-routed-published", []byte("ok\n"))
	t.Log("the real dual serve bound the unchanged signed blocking base, rejected a mismatched predecessor and published exact routed Work awaiting a node receipt")
	return query
}

func verifyOpenWrtRoutedAssignment(t *testing.T, ctx context.Context, dir string, config serveConfig, store *clientv3.Client,
	prior domain.InitialBlockPermit, key string, work *v1.SubmitIntentResponse, projection *v1.GetCommitWorkArtifactResponse, generation uint64,
	lease domain.OpenWrtForwardLease,
) {
	t.Helper()
	p := prior
	p.Platform, p.OperationID = domain.InitialBlockOpenWrtRouted, "openwrt-routed-install"
	p.ReleaseWorkID, p.PlanHash, p.ArtifactDigest = work.WorkId, projection.PlanHash, projection.ArtifactDigest
	p.TargetRevision, p.PreviousRevision, p.InputGeneration = work.Revision, prior.TargetRevision, generation
	p.ExpiresAt = time.Now().Add(90 * time.Second).UTC().Format(time.RFC3339)
	permitPath := filepath.Join(dir, "openwrt-routed-permit.json")
	operator := filepath.Join(dir, "compilation-operator.json")
	issue := func(permit domain.InitialBlockPermit, allow bool) {
		t.Helper()
		writeServeTestJSON(t, permitPath, permit)
		output, err := exec.CommandContext(ctx, "/tmp/switchyard", "authorize-block", "--config", operator, "--permit", permitPath).CombinedOutput()
		if (err == nil) != allow {
			t.Fatalf("routed authorization outcome %v, allowed=%v: %s", err, allow, output)
		}
	}
	wrong := p
	wrong.Platform = domain.InitialBlockOpenWrtFW4
	issue(wrong, false)
	issue(p, true)
	issue(p, true)

	encode := base64.RawURLEncoding.EncodeToString
	assigned := key + "-successor/" + strconv.FormatUint(p.TargetRevision, 10)
	operation := config.ETCD.Root + "/tenants/" + encode([]byte(p.TenantID)) + "/block-operations/" + encode([]byte(p.OperationID))
	for _, item := range []string{assigned, assigned + "-artifact", operation, key + "-confirmed", key + "-receipt/" + encode([]byte(prior.OperationID))} {
		if _, err := store.RoleGrantPermission(ctx, "fixture-node", item, "", clientv3.PermissionType(clientv3.PermRead)); err != nil {
			t.Fatal(err)
		}
	}
	node := nodeOpenWrtConfig{Authority: blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery},
		Scope:       domain.NodeRecoveryScope{TenantID: p.TenantID, NodeID: p.NodeID, NamespaceID: p.NamespaceID},
		OperationID: p.OperationID, TargetRevision: p.TargetRevision, Lease: lease}
	node.Authority.Intent.CertFile, node.Authority.Intent.KeyFile = filepath.Join(dir, "intent-node.pem"), filepath.Join(dir, "intent-node-key.pem")
	node.Authority.Recovery.ETCD.CertFile, node.Authority.Recovery.ETCD.KeyFile = filepath.Join(dir, "recovery-node.pem"), filepath.Join(dir, "recovery-node-key.pem")
	nodePath := filepath.Join(dir, "openwrt-routed-node.json")
	writeServeTestJSON(t, nodePath, node)
	args := []string{"node-openwrt-plan", "--config", nodePath}
	if raw, err := exec.CommandContext(ctx, "/tmp/switchyard", args...).Output(); err == nil || len(raw) != 0 {
		t.Fatal("the blocking reader accepted a routed assignment")
	}
	args = append(args, "--routed")
	command := exec.CommandContext(ctx, "/tmp/switchyard", args...)
	var stderr strings.Builder
	command.Stderr = &stderr
	raw, err := command.Output()
	var read nodeOpenWrtRoutedAssignment
	if err != nil || json.Unmarshal(raw, &read) != nil || read.Permit != p || read.Predecessor.Installation.Permit != prior ||
		read.Artifact.Plan.Capability.Preparation.Program.Lease != lease {
		t.Fatalf("node could not read the exact scoped routed permit: %v (%s)", err, stderr.String())
	}
	node.Lease.NetworkInterface = "foreign"
	writeServeTestJSON(t, nodePath, node)
	if raw, err := exec.CommandContext(ctx, "/tmp/switchyard", args...).Output(); err == nil || len(raw) != 0 {
		t.Fatal("a foreign native interface received the scoped routed permit")
	}
	t.Log("the operator issued and exactly replayed a routed permit; only the correct scoped mTLS routed reader obtained its projection")
}

func verifyOpenWrtRoutedAwaiting(t *testing.T, ctx context.Context, first, second *http.Client, query string, prior domain.InitialBlockPermit) {
	t.Helper()
	const awaiting = v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_AWAITING_CONFIRMATION
	for _, client := range []*http.Client{first, second} {
		code, raw := serveTestRequest(t, ctx, client, http.MethodGet, "/v1/commit-work"+query, nil, false)
		var result v1.GetCommitWorkResponse
		if code != http.StatusOK || protojson.Unmarshal(raw, &result) != nil {
			t.Fatalf("routed Work read failed: %d %s", code, raw)
		}
		state := result.GetRoutedInstallation()
		nodes := state.GetNodes()
		if state.GetPhase() != awaiting || state.GetDesiredRevision() != prior.TargetRevision+1 || len(nodes) != 1 ||
			nodes[0].GetNodeId() != prior.NodeID || nodes[0].GetNamespaceId() != prior.NamespaceID || nodes[0].GetConfirmedRevision() != prior.TargetRevision ||
			nodes[0].GetPhase() != awaiting {
			t.Fatalf("routed Work confirmed an unsigned route or lost the signed predecessor: %s", raw)
		}
	}
}

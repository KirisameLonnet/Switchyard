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
	first, second *http.Client, inputs domain.CompilationInputs, prior domain.InitialBlockPermit, key string, signingSeed []byte,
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
	permit := verifyOpenWrtRoutedAssignment(t, ctx, dir, config, intentStore, prior, key, &published, &artifact, inputs.Generation, preparation.Program.Lease)
	verifyOpenWrtRoutedWork(t, ctx, first, second, query, prior, false)
	writeServeTestFile(t, "/tmp/swy-openwrt-routed-published", []byte("ok\n"))
	t.Log("the real dual serve bound the unchanged signed blocking base, rejected a mismatched predecessor and published exact routed Work awaiting a node receipt")
	if os.Getenv("SWITCHYARD_OPENWRT_ROUTED_REBOOT") != "1" {
		verifyOpenWrtRoutedReceipt(t, ctx, dir, intentStore, first, second, query, key, prior, permit, preparation, signingSeed)
	}
	return query
}

func verifyOpenWrtRoutedAssignment(t *testing.T, ctx context.Context, dir string, config serveConfig, store *clientv3.Client,
	prior domain.InitialBlockPermit, key string, work *v1.SubmitIntentResponse, projection *v1.GetCommitWorkArtifactResponse, generation uint64,
	lease domain.OpenWrtForwardLease,
) domain.InitialBlockPermit {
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
	return p
}

func verifyOpenWrtRoutedReceipt(t *testing.T, ctx context.Context, dir string, store *clientv3.Client, first, second *http.Client,
	query, key string, prior, permit domain.InitialBlockPermit, preparation domain.OpenWrtRoutedPreparation, signingSeed []byte,
) {
	t.Helper()
	const proofFile = "/tmp/swy-openwrt-routed-proof.json"
	waitServeTestWithin(t, ctx, nil, 33*time.Second, "OpenWrt native routed signature", func() bool {
		_, err := os.Stat(proofFile)
		return err == nil
	})
	var proof domain.SignedOpenWrtRoutedInstallation
	if readAuthorizeInput(proofFile, &proof, 16<<10) != nil || proof.Installation.Permit != permit ||
		proof.Installation.RoutingDigest != preparation.RoutingDigest || proof.Installation.DefinitionsDigest != preparation.CandidateDefinitionsDigest {
		t.Fatal("native OpenWrt installation did not sign the exact routed Work")
	}
	verifyOpenWrtRoutedWork(t, ctx, first, second, query, prior, false)
	signing := ed25519.NewKeyFromSeed(signingSeed)
	defer clear(signing)
	changed := proof.Installation
	changed.ReplyDigest = strings.Repeat("0", 64)
	wrong, err := domain.SignOpenWrtRoutedInstallation(changed, signing)
	if err != nil {
		t.Fatal(err)
	}
	var endpoint nodeReceiptEndpoint
	if err := readAuthorizeInput(filepath.Join(openWrtGuestDir, "work-assigned.json"), &endpoint, 128<<10); err != nil {
		t.Fatal(err)
	}
	endpoint.Address = pfReceiptFirst
	report := filepath.Join(dir, "openwrt-routed-report.json")
	wrongFile := filepath.Join(dir, "openwrt-routed-wrong.json")
	writeServeTestJSON(t, report, endpoint)
	writeServeTestJSON(t, wrongFile, wrong)
	if out, err := exec.CommandContext(ctx, "/tmp/switchyard", "node-openwrt-report", "--routed", "--config", report, "--receipt", wrongFile).CombinedOutput(); err == nil || !bytes.Contains(out, []byte("code = FailedPrecondition")) {
		t.Fatalf("Work accepted incorrectly signed routed path evidence: %v %s", err, out)
	}
	writeServeTestFile(t, "/tmp/swy-openwrt-routed-report", []byte("ok\n"))
	waitServeTestWithin(t, ctx, nil, 20*time.Second, "native routed receipt replay across both Work replicas", func() bool {
		_, err := os.Stat("/tmp/swy-openwrt-routed-reported")
		return err == nil
	})
	verifyOpenWrtRoutedWork(t, ctx, first, second, query, prior, true)
	history := key + "-routed-receipt/" + base64.RawURLEncoding.EncodeToString([]byte(permit.OperationID))
	watermark := key + "-routed-confirmed"
	rows, err := store.Txn(ctx).Then(clientv3.OpGet(history), clientv3.OpGet(watermark)).Commit()
	if err != nil || len(rows.Responses) != 2 {
		t.Fatalf("could not read exact durable routed receipt: %v", err)
	}
	h, w := rows.Responses[0].GetResponseRange().Kvs, rows.Responses[1].GetResponseRange().Kvs
	exact := []byte(testJSON(t, proof))
	if len(h) != 1 || len(w) != 1 || h[0].CreateRevision != h[0].ModRevision || w[0].CreateRevision != h[0].ModRevision ||
		w[0].ModRevision != h[0].ModRevision || !bytes.Equal(h[0].Value, exact) || !bytes.Equal(w[0].Value, exact) {
		t.Fatal("Work did not atomically preserve the exact signed routed confirmation")
	}
	t.Log("the genuine OpenWrt routed receipt confirmed revision 2 on both Work replicas; a signed mismatched reply digest was rejected")
}

func verifyOpenWrtRoutedWork(t *testing.T, ctx context.Context, first, second *http.Client, query string, prior domain.InitialBlockPermit, confirmed bool) {
	t.Helper()
	phase, revision := v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_AWAITING_CONFIRMATION, prior.TargetRevision
	if confirmed {
		phase, revision = v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED, revision+1
	}
	for _, client := range []*http.Client{first, second} {
		code, raw := serveTestRequest(t, ctx, client, http.MethodGet, "/v1/commit-work"+query, nil, false)
		var result v1.GetCommitWorkResponse
		if code != http.StatusOK || protojson.Unmarshal(raw, &result) != nil {
			t.Fatalf("routed Work read failed: %d %s", code, raw)
		}
		state := result.GetRoutedInstallation()
		nodes := state.GetNodes()
		if state.GetPhase() != phase || state.GetDesiredRevision() != prior.TargetRevision+1 || len(nodes) != 1 ||
			nodes[0].GetNodeId() != prior.NodeID || nodes[0].GetNamespaceId() != prior.NamespaceID || nodes[0].GetConfirmedRevision() != revision ||
			nodes[0].GetPhase() != phase {
			t.Fatalf("routed Work phase %v or confirmed revision %d disagreed: %s", phase, revision, raw)
		}
	}
}

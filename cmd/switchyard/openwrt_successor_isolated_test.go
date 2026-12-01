//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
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
	"switchyard/internal/platform/openwrt"
)

func verifyOpenWrtSuccessors(t *testing.T, ctx context.Context, dir string, config serveConfig, store *clientv3.Client,
	first, second *http.Client, inputs domain.CompilationInputs, files map[string]string, prior domain.InitialBlockPermit, key string,
	issue func(domain.InitialBlockPermit, bool),
) {
	t.Helper()
	var previous domain.SignedOpenWrtBlockInstallation
	if err := readAuthorizeInput(openWrtGuestProof, &previous, 16<<10); err != nil {
		t.Fatal(err)
	}
	operationPrefix := strings.Split(key, "/nodes/")[0] + "/block-operations/"
	scope := openWrtReceiptFixtureScope
	waitFile := func(path string) {
		t.Helper()
		waitServeTestWithin(t, ctx, nil, 35*time.Second, filepath.Base(path), func() bool { _, err := os.Stat(path); return err == nil })
	}
	workState := func(work string, phase v1.RoutedInstallationPhase, desired, confirmed uint64) {
		t.Helper()
		for _, client := range []*http.Client{first, second} {
			code, body := serveTestRequest(t, ctx, client, http.MethodGet, "/v1/commit-work?tenantId=tenant-a&resourceId=policy&workId="+work, nil, false)
			var result v1.GetCommitWorkResponse
			if code != 200 || protojson.Unmarshal(body, &result) != nil {
				t.Fatalf("successor Work read: %d %s", code, body)
			}
			state := result.GetRoutedInstallation()
			if len(state.GetNodes()) != 1 || state.GetPhase() != phase || state.GetDesiredRevision() != desired || state.Nodes[0].ConfirmedRevision != confirmed {
				t.Fatalf("successor Work state differs from native confirmation: %s", body)
			}
		}
	}
	const awaiting = v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_AWAITING_CONFIRMATION
	const confirmed = v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED
	const superseded = v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_SUPERSEDED
	for _, phase := range []string{"update", "rollback", "reboot", "remove", "conflict"} {
		observationFile := "/tmp/swy-openwrt-" + phase + "-observation.json"
		waitFile(observationFile)
		var observed openwrt.FW4ForwardObservation
		if err := readAuthorizeInput(observationFile, &observed, 256<<10); err != nil {
			t.Fatal(err)
		}
		old := previous.Installation
		remove := phase == "rollback" || phase == "reboot" || phase == "remove"
		if observed.DefinitionsDigest != old.DefinitionsDigest {
			t.Fatal("guest lost previous confirmed declaration")
		}
		expected := domain.OpenWrtForwardBlockPrior{L3Device: observed.Network.L3Device, NetworkDigest: observed.Native.NetworkConfigDigest,
			FirewallDigest: observed.Native.FirewallConfigDigest, DefinitionsDigest: observed.DefinitionsDigest, JumpDigest: observed.JumpDigest, ActiveChainDigest: observed.ActiveChainDigest}
		inputs.Generation++
		inv := strings.NewReplacer("10.0.0.0/24", "10.0.1.0/24", "2001:db8:1::/64", "2001:db8:9::/64").Replace(files["inventory"])
		if remove {
			inv = testJSON(t, map[string]any{"schemaVersion": compiler.InventoryCompileSchema, "complete": true, "ingress": []any{
				map[string]any{"tenantId": "tenant-b", "subjectId": "role-b", "nodeId": scope.NodeID, "namespaceId": scope.NamespaceID, "interface": expected.L3Device, "sources": []string{"10.1.0.0/24"}},
			}})
		}
		cap := compiler.OpenWrtForwardCapabilities{Schema: compiler.OpenWrtForwardCapabilitiesSchema, Nodes: []compiler.OpenWrtForwardCapability{{
			NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, OwnerTenant: scope.TenantID, System: observed.Native.Version, Target: observed.Native.Target,
			Lease: domain.OpenWrtForwardLease{LeaseID: "probe", NetworkInterface: "swy_probe"}, Expected: expected,
			PreviousReceiptDigest: serveTestDigest([]byte(testJSON(t, previous))), Remove: remove,
		}}}
		inputs.Inventory.Content = []byte(inv)
		inputs.Capabilities.Content = []byte(testJSON(t, cap))
		for _, snap := range []*domain.Snapshot{&inputs.Inventory, &inputs.Capabilities} {
			snap.Version = fmt.Sprintf("fixture-%d", inputs.Generation)
			snap.Digest = serveTestDigest(snap.Content)
		}
		registerServeCompilationInputs(t, ctx, dir, config, inputs)
		revision := inputs.Generation
		rawIntent := base64.StdEncoding.EncodeToString([]byte(files["intent"]))
		body := []byte(testJSON(t, map[string]any{"tenantId": scope.TenantID, "resourceId": "policy", "expectedRevision": strconv.FormatUint(revision-1, 10), "candidate": rawIntent}))
		code, raw := serveTestRequest(t, ctx, first, http.MethodPost, "/v1/intent:preview", body, true)
		var preview v1.PreviewIntentResponse
		if code != 200 || protojson.Unmarshal(raw, &preview) != nil || len(preview.PlanHash) != 64 {
			t.Fatalf("preview %s: %d %s", phase, code, raw)
		}
		operation := "openwrt-" + phase
		body = []byte(testJSON(t, map[string]any{"tenantId": scope.TenantID, "resourceId": "policy", "expectedRevision": strconv.FormatUint(revision-1, 10), "intentJson": rawIntent,
			"requestId": operation, "idempotencyKey": operation, "planHash": preview.PlanHash}))
		code, raw = serveTestRequest(t, ctx, second, http.MethodPost, "/v1/intent:submit", body, true)
		var published v1.SubmitIntentResponse
		if code != 200 || protojson.Unmarshal(raw, &published) != nil || published.Revision != revision {
			t.Fatalf("submit %s: %d %s", phase, code, raw)
		}
		code, raw = serveTestRequest(t, ctx, first, http.MethodGet, "/v1/commit-work/artifact?tenantId=tenant-a&resourceId=policy&workId="+published.WorkId, nil, false)
		var artifact v1.GetCommitWorkArtifactResponse
		if code != 200 || protojson.Unmarshal(raw, &artifact) != nil || artifact.ArtifactDigest != serveTestDigest(artifact.Artifact) {
			t.Fatalf("artifact %s: %d %s", phase, code, raw)
		}
		projection, err := compiler.ProjectOpenWrtBlockArtifact(artifact.Artifact, scope.TenantID, scope.NodeID, scope.NamespaceID, preview.PlanHash)
		if err != nil || projection.Plan.Program.Remove != remove || projection.Plan.Program.PreviousReceiptDigest != cap.Nodes[0].PreviousReceiptDigest {
			t.Fatalf("invalid successor projection: %v", err)
		}
		next := old.Permit
		next.OperationID, next.ReleaseWorkID, next.PlanHash, next.ArtifactDigest = operation, published.WorkId, preview.PlanHash, artifact.ArtifactDigest
		next.TargetRevision, next.PreviousRevision, next.InputGeneration = revision, old.Permit.TargetRevision, inputs.Generation
		next.ExpiresAt = time.Now().Add(2 * time.Minute).UTC().Format(time.RFC3339)
		wrong := next
		wrong.PreviousRevision = 0
		issue(wrong, false)
		if revision > 2 {
			wrong = next
			wrong.PreviousRevision = 1
			issue(wrong, false)
		}
		successorKey := key + "-successor/" + strconv.FormatUint(revision, 10)
		for _, aclKey := range []string{successorKey, successorKey + "-artifact", operationPrefix + base64.RawURLEncoding.EncodeToString([]byte(operation))} {
			if _, err := store.RoleGrantPermission(ctx, "fixture-node", aclKey, "", clientv3.PermissionType(clientv3.PermRead)); err != nil {
				t.Fatal(err)
			}
		}
		issue(next, true)
		issue(next, true)
		workState(next.ReleaseWorkID, awaiting, revision, old.Permit.TargetRevision)
		writeServeTestFile(t, "/tmp/swy-openwrt-"+phase+"-issued", []byte("issued\n"))
		outcome := "/tmp/swy-openwrt-" + phase + "-result.json"
		waitFile(outcome)
		if phase == "rollback" || phase == "reboot" || phase == "conflict" {
			data, err := os.ReadFile(outcome)
			if err != nil || !bytes.Equal(data, []byte("true")) {
				t.Fatalf("guest did not verify the native outcome for %s", phase)
			}
			workState(next.ReleaseWorkID, awaiting, revision, old.Permit.TargetRevision)
			continue
		}
		var proof domain.SignedOpenWrtBlockInstallation
		if err := readAuthorizeInput(outcome, &proof, 16<<10); err != nil || proof.Installation.Permit != next ||
			proof.Installation.DefinitionsDigest != serveTestDigest(compiler.RenderOpenWrtFW4Block(projection.Plan.Program)) {
			t.Fatalf("incorrect native proof for %s: %v", phase, err)
		}
		workState(next.ReleaseWorkID, confirmed, revision, revision)
		workState(prior.ReleaseWorkID, superseded, revision, revision)
		previous = proof
	}
	t.Log("stock OpenWrt successor through both Work replicas: replaced dual-stack declaration, failed reload and reboot restored the predecessor, explicit removal verified an empty managed chain, external edits conflicted, original signed report replay left latest waterline intact")
}

//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func verifyMixedReleaseRestore(t *testing.T, ctx context.Context, dir string, config serveConfig, source *clientv3.Client,
	first, second *http.Client, v1Artifact v1.GetCommitWorkArtifactResponse,
) {
	t.Helper()
	var snapshots []domain.Snapshot
	if readAuthorizeInput("/tmp/mixed-inputs-v2.json", &snapshots, 200<<10) != nil || len(snapshots) != 4 {
		t.Fatal("missing mixed v2 restore inputs")
	}
	inputs := domain.CompilationInputs{TenantID: "tenant-a", ResourceID: "policy", Generation: 2}
	var candidate []byte
	for _, snapshot := range snapshots {
		snapshot.Content = bytes.ReplaceAll(snapshot.Content, []byte(`"tenant"`), []byte(`"tenant-a"`))
		snapshot.Digest = serveTestDigest(snapshot.Content)
		switch snapshot.Kind {
		case domain.SnapshotInventory:
			inputs.Inventory = snapshot
		case domain.SnapshotCapabilities:
			inputs.Capabilities = snapshot
		case domain.SnapshotSources:
			inputs.Sources = snapshot
		case domain.SnapshotIntent:
			candidate = snapshot.Content
		}
	}
	registerServeCompilationInputs(t, ctx, dir, config, inputs)
	request := map[string]any{"tenantId": inputs.TenantID, "resourceId": inputs.ResourceID, "expectedRevision": "1", "candidate": candidate}
	code, raw := serveTestRequest(t, ctx, first, http.MethodPost, "/v1/intent:preview", []byte(testJSON(t, request)), true)
	var preview v1.PreviewIntentResponse
	if code != http.StatusOK || protojson.Unmarshal(raw, &preview) != nil {
		t.Fatalf("mixed v2 restore preview: %d %s", code, raw)
	}
	delete(request, "candidate")
	request["intentJson"], request["planHash"] = candidate, preview.PlanHash
	request["requestId"], request["idempotencyKey"] = "mixed-restore-v2", "mixed-restore-v2"
	code, raw = serveTestRequest(t, ctx, second, http.MethodPost, "/v1/intent:submit", []byte(testJSON(t, request)), true)
	var commit v1.SubmitIntentResponse
	if code != http.StatusOK || protojson.Unmarshal(raw, &commit) != nil || commit.Revision != 2 {
		t.Fatalf("mixed v2 restore commit: %d %s", code, raw)
	}
	query := "?tenantId=tenant-a&resourceId=policy&workId=" + commit.WorkId
	code, raw = serveTestRequest(t, ctx, first, http.MethodGet, "/v1/commit-work/artifact"+query, nil, false)
	var v2Artifact v1.GetCommitWorkArtifactResponse
	if code != http.StatusOK || protojson.Unmarshal(raw, &v2Artifact) != nil || v2Artifact.PlanHash != preview.PlanHash || v2Artifact.Revision != 2 {
		t.Fatal("mixed v2 artifact unavailable before sealing")
	}
	artifacts := []v1.GetCommitWorkArtifactResponse{v1Artifact, v2Artifact}
	for i, artifact := range artifacts {
		var header struct {
			Schema string `json:"schemaVersion"`
		}
		if json.Unmarshal(artifact.Artifact, &header) != nil || header.Schema != []string{compiler.MixedRoutePlanSchema, compiler.MixedRoutePlanSchemaV2}[i] {
			t.Fatal("restore fixtures did not publish both mixed schemas")
		}
	}
	operator := filepath.Join(dir, "mixed-checkpoint-operator.json")
	writeServeTestJSON(t, operator, authorityCheckpointConfig{maintenanceConfig: maintenanceConfig{Intent: config.ETCD, Recovery: config.Recovery}})
	for _, command := range []string{"maintenance", "checkpoint-authority"} {
		if out, err := exec.CommandContext(ctx, "/tmp/switchyard", command, "--config", operator).CombinedOutput(); err != nil {
			t.Fatalf("formal mixed %s: %v %s", command, err, out)
		}
	}
	if code, _ := serveTestRequest(t, ctx, first, http.MethodGet, "/v1/commit-work/artifact"+query, nil, false); code != http.StatusServiceUnavailable {
		t.Fatal("sealed old runtime still returned release bytes")
	}
	snapshot := filepath.Join(dir, "mixed-sealed.db")
	saveServeTestIntentSnapshot(t, ctx, config.ETCD, source, snapshot)
	restore := func(label string) (authorityCheckpointConfig, *clientv3.Client) {
		t.Helper()
		cfg, client, _, _ := startServeTestEtcdAs(t, ctx, dir, label, snapshot, "intent-client")
		cfg.Root = config.ETCD.Root
		r, err := client.Get(ctx, cfg.Root+"/authority/writer-head")
		if err != nil || len(r.Kvs) != 1 {
			t.Fatal("restored mixed mirror missing")
		}
		return authorityCheckpointConfig{maintenanceConfig: maintenanceConfig{Intent: cfg, Recovery: config.Recovery}, RestoredClusterID: r.Header.ClusterId}, client
	}
	matching, restored := restore("mixed-exact")
	file := filepath.Join(dir, "mixed-restored-reader.json")
	writeServeTestJSON(t, file, matching)
	if out, err := exec.CommandContext(ctx, "/tmp/switchyard", "audit-restore", "--config", file).CombinedOutput(); err != nil {
		t.Fatalf("formal mixed restored audit: %v %s", err, out)
	}
	read := func(cfg authorityCheckpointConfig, artifact v1.GetCommitWorkArtifactResponse, accept bool) {
		t.Helper()
		writeServeTestJSON(t, file, cfg)
		out, err := exec.CommandContext(ctx, "/tmp/switchyard", "read-restored-release", "--config", file, "--tenant", artifact.TenantId, "--resource", artifact.ResourceId, "--work", artifact.WorkId).CombinedOutput()
		if !accept {
			if err == nil || bytes.HasPrefix(out, []byte("{")) ||
				!bytes.Contains(out, []byte(etcd.ErrCheckpoint.Error())) && !bytes.Contains(out, []byte(etcd.ErrCheckpointMismatch.Error())) &&
					!bytes.Contains(out, []byte(etcd.ErrCheckpointRelease.Error())) && !bytes.Contains(out, []byte(etcd.ErrWriterClosed.Error())) {
				t.Fatalf("unproved restored release read was not explicitly refused: %v %s", err, out)
			}
			t.Logf("restored read refused: cluster=%d authority=%s tenant=%s resource=%s work=%s exit=%v result=%s", cfg.RestoredClusterID, cfg.Recovery.AuthorityID, artifact.TenantId, artifact.ResourceId, artifact.WorkId, err, strings.TrimSpace(string(out)))
			return
		}
		var actual v1.GetCommitWorkArtifactResponse
		if err != nil || protojson.Unmarshal(out, &actual) != nil || actual.TenantId != artifact.TenantId || actual.ResourceId != artifact.ResourceId || actual.WorkId != artifact.WorkId || actual.Revision != artifact.Revision ||
			actual.PlanHash != artifact.PlanHash || actual.ArtifactDigest != artifact.ArtifactDigest || !bytes.Equal(actual.Artifact, artifact.Artifact) {
			t.Fatalf("formal restored release bytes or identity changed: %v %s", err, out)
		}
		t.Logf("restored exact release: cluster=%d work=%s revision=%d PlanHash=%s artifactDigest=%s bytes=%d", cfg.RestoredClusterID, actual.WorkId, actual.Revision, actual.PlanHash, actual.ArtifactDigest, len(actual.Artifact))
		verifyRestoredMixedViews(t, ctx, dir, actual)
	}
	for _, artifact := range artifacts {
		read(matching, artifact, true)
	}
	wrong := matching
	wrong.Recovery.AuthorityID = "unissued-authority"
	read(wrong, v2Artifact, false)
	wrong = matching
	wrong.RestoredClusterID++
	read(wrong, v1Artifact, false)
	foreign := v1Artifact
	foreign.ResourceId = "foreign-resource"
	read(matching, foreign, false)
	for index, artifact := range artifacts {
		negative, client := restore("mixed-missing-" + strconv.Itoa(index))
		key := config.ETCD.Root + "/tenants/" + base64.RawURLEncoding.EncodeToString([]byte(artifact.TenantId)) + "/work/" + base64.RawURLEncoding.EncodeToString([]byte(artifact.WorkId)) + "-release"
		if result, err := client.Delete(ctx, key); err != nil || result.Deleted != 1 {
			t.Fatal("missing-artifact negative did not delete its exact restored manifest")
		}
		read(negative, artifact, false)
	}
	tampered, changed := restore("mixed-corrupt")
	key := config.ETCD.Root + "/tenants/" + base64.RawURLEncoding.EncodeToString([]byte(v2Artifact.TenantId)) + "/work/" + base64.RawURLEncoding.EncodeToString([]byte(v2Artifact.WorkId)) + "-release"
	r, err := changed.Get(ctx, key)
	if err != nil || len(r.Kvs) != 1 {
		t.Fatal("missing v2 tamper target")
	}
	var publication map[string]json.RawMessage
	if json.Unmarshal(r.Kvs[0].Value, &publication) != nil {
		t.Fatal("invalid actual v2 manifest")
	}
	publication["artifact"] = json.RawMessage(testJSON(t, bytes.Repeat([]byte("x"), len(v2Artifact.Artifact))))
	if _, err := changed.Put(ctx, key, testJSON(t, publication)); err != nil {
		t.Fatal(err)
	}
	read(tampered, v2Artifact, false)
	for _, client := range []*clientv3.Client{source, restored} {
		mirror, err := client.Get(ctx, config.ETCD.Root+"/authority/writer-head")
		if err != nil || len(mirror.Kvs) != 1 || !strings.HasPrefix(string(mirror.Kvs[0].Value), "maintenance:") {
			t.Fatal("artifact read opened a source or restored writer")
		}
	}
	t.Log("formal HTTPS published mixed v1 and v2; independent maintenance/checkpoint plus a distinct restored mTLS etcd preserved both Work identities and exact artifact bytes; read-restored-release, explain-plan and Linux/PF projection commands verified both schemas; missing v1/v2 manifests, corrupt bytes, wrong resource/cluster/authority rejected, writers remained sealed; no native takeover is claimed")
}

func verifyRestoredMixedViews(t *testing.T, ctx context.Context, dir string, artifact v1.GetCommitWorkArtifactResponse) {
	t.Helper()
	file := filepath.Join(dir, "restored-plan-"+strconv.FormatUint(artifact.Revision, 10)+".json")
	writeServeTestFile(t, file, artifact.Artifact)
	var header struct {
		Schema string `json:"schemaVersion"`
	}
	if json.Unmarshal(artifact.Artifact, &header) != nil {
		t.Fatal("invalid restored artifact")
	}
	for _, scope := range []struct {
		local    domain.NodeRecoveryScope
		platform compiler.RoutePlatform
	}{{mixedLinuxScope, compiler.RoutePlatformLinux}, {mixedPFScope, compiler.RoutePlatformOPNsense}} {
		args := []string{"project-route-plan", "--tenant", artifact.TenantId, "--plan", file, "--plan-hash", artifact.PlanHash, "--node", scope.local.NodeID, "--namespace", scope.local.NamespaceID, "--platform", string(scope.platform)}
		raw, err := exec.CommandContext(ctx, "/tmp/switchyard", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("restored %s projection command: %v %s", scope.platform, err, raw)
		}
		var linux domain.LinuxRoutedProgram
		var pf compiler.OPNsenseNativePlan
		if header.Schema == compiler.MixedRoutePlanSchema {
			if scope.platform == compiler.RoutePlatformLinux {
				var projected compiler.LinuxHostNodeArtifact
				if json.Unmarshal(raw, &projected) != nil || compiler.VerifyLinuxHostNodeArtifact(projected, artifact.TenantId, scope.local.NodeID, scope.local.NamespaceID, artifact.PlanHash) != nil {
					t.Fatal("restored v1 Linux scope invalid")
				}
				linux = projected.Plan.Program
			} else {
				var projected compiler.OPNsenseNodeArtifact
				if json.Unmarshal(raw, &projected) != nil || compiler.VerifyOPNsenseNodeArtifact(projected, artifact.TenantId, scope.local.NodeID, scope.local.NamespaceID, artifact.PlanHash) != nil {
					t.Fatal("restored v1 PF scope invalid")
				}
				pf = projected.Plan
			}
		} else {
			projected, _, err := compiler.VerifyStagedRouteNodeArtifact(raw, artifact.TenantId, compiler.StagedRouteScope{RouteScope: compiler.RouteScope{NodeID: scope.local.NodeID, NamespaceID: scope.local.NamespaceID}, Platform: scope.platform}, domain.PrepareReturn, artifact.PlanHash)
			if err != nil {
				t.Fatal(err)
			}
			if projected.Linux != nil {
				linux = projected.Linux.Program
			} else {
				pf = projected.OPNsense.Native
			}
		}
		var subject, iface, source, target string
		protocol, port := 17, 4443
		if scope.platform == compiler.RoutePlatformLinux {
			route := linux.Routes[0]
			subject, iface, source, target = route.SubjectID, route.Ingress, route.Source.String(), route.Destination.String()
			if route.Transport != nil {
				protocol, port = int(route.Transport.Protocol), int(route.Transport.First)
			}
		} else {
			route := pf.Routes[0]
			rule := route.Candidates[0].Evidence.Rule
			subject, iface, source, target = route.SubjectID, rule.Device, rule.Source.String(), rule.Destination.String()
			protocol, port = 17, int(rule.DestinationPort)
			if rule.Protocol == "tcp" {
				protocol = 6
			}
		}
		explain := []string{"explain-plan", "--tenant", artifact.TenantId, "--plan", file, "--plan-hash", artifact.PlanHash, "--node", scope.local.NodeID, "--namespace", scope.local.NamespaceID, "--interface", iface, "--subject", subject, "--src", source, "--dst", target, "--protocol", strconv.Itoa(protocol), "--port", strconv.Itoa(port)}
		raw, err = exec.CommandContext(ctx, "/tmp/switchyard", explain...).CombinedOutput()
		var result compiler.CompiledTrafficExplanation
		if err != nil || json.Unmarshal(raw, &result) != nil || result.PlanHash != artifact.PlanHash || result.NodeID != scope.local.NodeID || result.Disposition != domain.ActionRoute || (result.NativePFRule != nil) != (scope.platform == compiler.RoutePlatformOPNsense) {
			t.Fatalf("restored explanation mismatch: %v %s", err, raw)
		}
		args[len(args)-3] = "unissued-namespace"
		if output, err := exec.CommandContext(ctx, "/tmp/switchyard", args...).CombinedOutput(); err == nil || len(output) == 0 {
			t.Fatal("restored projection accepted the wrong namespace")
		}
	}
}

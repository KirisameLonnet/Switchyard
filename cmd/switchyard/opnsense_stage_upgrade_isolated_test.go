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
	"strconv"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

func verifyOPNsenseStageRevisions(t *testing.T, ctx context.Context, dir string, config serveConfig, store *clientv3.Client,
	first, second *http.Client, inputs domain.CompilationInputs, original []byte, previous domain.RouteStageRelease,
	traffic pfReleaseTraffic, run func(string, any, any),
) {
	t.Helper()
	scope := domain.NodeRecoveryScope{TenantID: pfReleaseTenant, NodeID: pfReleaseNode, NamespaceID: pfReleaseScope}
	root := mixedStagePrefix(config.ETCD.Root, scope)
	enc := base64.RawURLEncoding.EncodeToString
	read := func(path string) []byte {
		t.Helper()
		r, err := store.Get(ctx, path)
		if err != nil || len(r.Kvs) != 1 {
			t.Fatalf("native PF revision record: %s %v", path, err)
		}
		return bytes.Clone(r.Kvs[0].Value)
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
	for version := uint64(2); version <= 3; version++ {
		label := strconv.FormatUint(version, 10)
		prefix := "/tmp/pf-stage-upgrade-" + label
		waitServeTestWithin(t, ctx, nil, 18*time.Second, "fresh PF staged successor inputs", func() bool { _, err := os.Stat(prefix + "-observation.json"); return err == nil })
		var observed struct {
			Fixture    string                        `json:"switchyardFixture"`
			Version    uint64                        `json:"version"`
			Candidates []domain.OPNsenseRuleEvidence `json:"candidates"`
		}
		if readAuthorizeInput(prefix+"-observation.json", &observed, 32<<10) != nil || len(observed.Candidates) != 2 ||
			observed.Fixture != "pf-staged-upgrade-observation" || observed.Version != version ||
			!observed.Candidates[0].Valid() || !observed.Candidates[1].Valid() || observed.Candidates[0].PFRulesDigest != observed.Candidates[1].PFRulesDigest {
			t.Fatal("invalid actual PF successor observations")
		}
		target, egress := observed.Candidates[0], "egress-a"
		candidate := bytes.Replace(original, []byte(`"egress-b"`), []byte(`"egress-a"`), 1)
		if version == 3 {
			target, egress, candidate = observed.Candidates[1], "egress-b", original
		}
		for _, slot := range []*domain.Snapshot{&inputs.Inventory, &inputs.Capabilities} {
			var mixed, local map[string]json.RawMessage
			if json.Unmarshal(slot.Content, &mixed) != nil || json.Unmarshal(mixed["opnsense"], &local) != nil {
				t.Fatal("invalid mixed PF base")
			}
			if slot.Kind == domain.SnapshotInventory {
				local["witnesses"] = json.RawMessage(testJSON(t, []any{servePFPathWitness(t, egress, target, 1500, traffic)}))
			} else {
				var nodes []map[string]json.RawMessage
				if json.Unmarshal(local["nodes"], &nodes) != nil || len(nodes) != 1 {
					t.Fatal("invalid scoped PF capabilities")
				}
				nodes[0]["rules"] = json.RawMessage(testJSON(t, []any{map[string]any{"subjectId": pfReleaseSubject, "candidates": []any{
					map[string]any{"egressId": "egress-a", "evidence": observed.Candidates[0]}, map[string]any{"egressId": "egress-b", "evidence": observed.Candidates[1]},
				}}}))
				local["nodes"] = json.RawMessage(testJSON(t, nodes))
			}
			mixed["opnsense"] = json.RawMessage(testJSON(t, local))
			slot.Content = []byte(testJSON(t, mixed))
			slot.Digest = serveTestDigest(slot.Content)
		}
		inputs.Generation++
		registerServeCompilationInputs(t, ctx, dir, config, inputs)
		request := map[string]any{"tenantId": scope.TenantID, "resourceId": "policy", "expectedRevision": strconv.FormatUint(previous.Revision, 10), "candidate": candidate}
		code, raw := serveTestRequest(t, ctx, first, http.MethodPost, "/v1/intent:preview", []byte(testJSON(t, request)), true)
		var preview v1.PreviewIntentResponse
		if code != http.StatusOK || protojson.Unmarshal(raw, &preview) != nil {
			t.Fatalf("PF staged successor preview: %d %s", code, raw)
		}
		delete(request, "candidate")
		request["intentJson"], request["planHash"] = candidate, preview.PlanHash
		request["requestId"], request["idempotencyKey"] = "pf-stage-version-"+label, "pf-stage-version-"+label
		code, raw = serveTestRequest(t, ctx, second, http.MethodPost, "/v1/intent:submit", []byte(testJSON(t, request)), true)
		var commit v1.SubmitIntentResponse
		if code != http.StatusOK || protojson.Unmarshal(raw, &commit) != nil || commit.Revision != version {
			t.Fatalf("PF staged successor commit: %d %s", code, raw)
		}
		query := "?tenantId=" + scope.TenantID + "&resourceId=policy&workId=" + commit.WorkId
		code, raw = serveTestRequest(t, ctx, first, http.MethodGet, "/v1/commit-work/artifact"+query, nil, false)
		var artifact v1.GetCommitWorkArtifactResponse
		if code != http.StatusOK || protojson.Unmarshal(raw, &artifact) != nil || artifact.PlanHash != preview.PlanHash {
			t.Fatal("PF successor artifact unavailable")
		}
		release := domain.RouteStageRelease{ResourceID: "policy", WorkID: commit.WorkId, Revision: version, InputGeneration: inputs.Generation, PlanHash: preview.PlanHash, ArtifactDigest: artifact.ArtifactDigest}
		old := read(root + "activated")
		var predecessor domain.SignedRouteStageReceipt
		if json.Unmarshal(old, &predecessor) != nil || !predecessor.Receipt.Permit.ValidAt(time.Now()) {
			t.Fatal("old PF writer must still be live for the fencing check")
		}
		var assignment domain.RouteStageAssignment
		run("assign-route-stages", routeStageAssignRequest{scope, "opnsense", release}, &assignment)
		digest, _ := predecessor.Digest()
		if assignment.PredecessorDigest != digest || assignment.Fence != version {
			t.Fatal("PF replacement lost its exact signed predecessor")
		}
		oldPermit := filepath.Join(dir, "pf-stage-old-permit.json")
		writeServeTestJSON(t, oldPermit, predecessor.Receipt.Permit)
		rejected, claimErr := exec.CommandContext(ctx, "/tmp/switchyard", "claim-route-stage", "--config", filepath.Join(dir, "stage-return-authority.json"), "--input", oldPermit).CombinedOutput()
		if claimErr == nil || !predecessor.Receipt.Permit.ValidAt(time.Now()) ||
			!bytes.Contains(rejected, []byte(domain.ErrRouteStagePermit.Error())) && !bytes.Contains(rejected, []byte("no longer authorized")) {
			t.Fatalf("live superseded PF claim was not fenced: %v %s", claimErr, rejected)
		}
		permits := map[string]domain.RouteStagePermit{}
		for _, stage := range []domain.NativeStage{domain.PrepareEgress, domain.PrepareReturn, domain.ProtectIngress} {
			var permit domain.RouteStagePermit
			run("issue-route-stage", routeStageIssueRequest{assignment, stage, "pf-version-" + label + "-" + string(stage), 90}, &permit)
			permits[string(stage)] = permit
		}
		writeServeTestJSON(t, prefix+"-prepare.json", permits)
		waitServeTestWithin(t, ctx, nil, 18*time.Second, "PF successor native preparations", func() bool { _, err := os.Stat(prefix + "-prepared"); return err == nil })
		if !bytes.Equal(old, read(root+"activated")) {
			t.Fatal("PF preparations moved the installed waterline")
		}
		var activation domain.RouteStagePermit
		run("issue-route-stage", routeStageIssueRequest{assignment, domain.ActivateIngress, "pf-version-" + label + "-activate", 90}, &activation)
		writeServeTestJSON(t, prefix+"-activate.json", activation)
		waitServeTestWithin(t, ctx, nil, 30*time.Second, "PF staged successor native result", func() bool { _, err := os.Stat(prefix + "-installed.json"); return err == nil })
		var proof domain.SignedRouteStageReceipt
		if readAuthorizeInput(prefix+"-installed.json", &proof, 32<<10) != nil || !proof.Receipt.Permit.Equal(activation) ||
			!bytes.Equal(read(root+"activated"), []byte(testJSON(t, proof))) || !bytes.Equal(read(root+"receipts/"+enc([]byte(activation.OperationID))), []byte(testJSON(t, proof))) {
			t.Fatal("PF successor did not atomically record its exact native receipt")
		}
		for _, browser := range []*http.Client{first, second} {
			code, raw = serveTestRequest(t, ctx, browser, http.MethodGet, "/v1/commit-work"+query, nil, false)
			var work v1.GetCommitWorkResponse
			if code != http.StatusOK || protojson.Unmarshal(raw, &work) != nil || work.GetRoutedInstallation().GetPhase() != v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_PARTIAL {
				t.Fatalf("PF successor Work: %d %s", code, raw)
			}
			for _, node := range work.GetRoutedInstallation().GetNodes() {
				if node.NodeId == scope.NodeID && node.GetConfirmedRevision() != version {
					t.Fatal("PF successor Work lost confirmed revision")
				}
			}
		}
		for path, value := range retained {
			if !bytes.Equal(read(path), value) {
				t.Fatal("PF successor overwrote a historical signature")
			}
		}
		remember()
		previous = release
	}
	t.Log("real native PF staged revisions 1→2→3 switched B→A→B with fresh model/PF snapshots, exact signed predecessors and preserved archives; both Work replicas retained partial status with Linux uninstalled; traffic is scoped IPv4 TCP, not the mixed dual-stack topology")
}

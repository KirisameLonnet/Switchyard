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
	"strconv"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

func mixedUpgradeInputs(t *testing.T, ctx context.Context, previous domain.CompilationInputs, version uint64) domain.CompilationInputs {
	t.Helper()
	base := "/tmp/mixed-upgrade-" + strconv.FormatUint(version, 10)
	var linuxCaps json.RawMessage
	waitServeTestWithin(t, ctx, nil, 20*time.Second, "new native Linux rules base", func() bool { return readAuthorizeInput(base+"-linux-capabilities.json", &linuxCaps, 128<<10) == nil })
	var linuxPaths, pfPaths, bindings []map[string]any
	for _, fam := range mixedNativeFamilies {
		var observed struct {
			Fixture string                      `json:"switchyardFixture"`
			Family  domain.PathAddressFamily    `json:"family"`
			Result  domain.OPNsenseRuleEvidence `json:"result"`
		}
		waitServeTestWithin(t, ctx, nil, 20*time.Second, "new native PF "+string(fam.family), func() bool {
			return readAuthorizeInput(base+"-pf-"+string(fam.family)+".json", &observed, 64<<10) == nil
		})
		if observed.Fixture != "mixed-pf-observation" || observed.Family != fam.family || !observed.Result.Valid() {
			t.Fatal("invalid new native PF evidence")
		}
		evidence := observed.Result
		linuxPaths = append(linuxPaths, mixedNativeWitness(fam, evidence, false))
		pfPaths = append(pfPaths, mixedNativeWitness(fam, evidence, true))
		bindings = append(bindings, map[string]any{"subjectId": "managed", "candidates": []any{map[string]any{"egressId": mixedNativeEgress, "evidence": evidence}}})
	}
	next := previous
	next.Generation++
	for _, slot := range []*domain.Snapshot{&next.Inventory, &next.Capabilities} {
		var mixed, pf map[string]json.RawMessage
		if json.Unmarshal(slot.Content, &mixed) != nil || json.Unmarshal(mixed["opnsense"], &pf) != nil {
			t.Fatal("invalid mixed upgrade base")
		}
		if slot.Kind == domain.SnapshotInventory {
			var linux map[string]json.RawMessage
			if json.Unmarshal(mixed["linux"], &linux) != nil {
				t.Fatal("invalid Linux upgrade base")
			}
			linux["witnesses"] = json.RawMessage(testJSON(t, linuxPaths))
			mixed["linux"] = json.RawMessage(testJSON(t, linux))
			pf["witnesses"] = json.RawMessage(testJSON(t, pfPaths))
		} else {
			mixed["linux"] = linuxCaps
			var nodes []map[string]json.RawMessage
			if json.Unmarshal(pf["nodes"], &nodes) != nil || len(nodes) != 1 {
				t.Fatal("invalid PF upgrade capabilities")
			}
			nodes[0]["rules"] = json.RawMessage(testJSON(t, bindings))
			pf["nodes"] = json.RawMessage(testJSON(t, nodes))
		}
		mixed["opnsense"] = json.RawMessage(testJSON(t, pf))
		slot.Content = []byte(testJSON(t, mixed))
		slot.Digest = serveTestDigest(slot.Content)
	}
	return next
}

func verifyMixedNativeRevisions(t *testing.T, ctx context.Context, dir string, config serveConfig, store *clientv3.Client,
	first, second *http.Client, signers mixedReleaseSigners, previous domain.RouteStageRelease, inputs domain.CompilationInputs,
	original []byte, replicas routedSchedulingReplicas, nodes mixedStageNodeClients,
) {
	t.Helper()
	root := func(scope domain.NodeRecoveryScope) string { return mixedStagePrefix(config.ETCD.Root, scope) }
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	read := func(path string) []byte {
		t.Helper()
		r, err := store.Get(ctx, path)
		if err != nil || len(r.Kvs) != 1 {
			t.Fatalf("mixed native revision record %s: %v", path, err)
		}
		return bytes.Clone(r.Kvs[0].Value)
	}
	retained := map[string][]byte{}
	remember := func() {
		t.Helper()
		for _, scope := range []domain.NodeRecoveryScope{mixedLinuxScope, mixedPFScope} {
			rows, err := store.Get(ctx, root(scope)+"receipts/", clientv3.WithPrefix())
			if err != nil {
				t.Fatal(err)
			}
			for _, row := range rows.Kvs {
				retained[string(row.Key)] = bytes.Clone(row.Value)
			}
		}
	}
	remember()
	changed := bytes.Replace(original, []byte(`"id":"mixed-ipv4"`), []byte(`"id":"mixed-ipv4-successor"`), 1)
	if bytes.Equal(changed, original) {
		t.Fatal("mixed successor did not change its policy")
	}
	for version := uint64(2); version <= 3; version++ {
		label := strconv.FormatUint(version, 10)
		marker := "/tmp/mixed-upgrade-" + label
		inputs = mixedUpgradeInputs(t, ctx, inputs, version)
		baselines := map[domain.NodeRecoveryScope]domain.SignedRouteStageReceipt{}
		for _, scope := range []domain.NodeRecoveryScope{mixedLinuxScope, mixedPFScope} {
			var proof domain.SignedRouteStageReceipt
			if json.Unmarshal(read(root(scope)+"activated"), &proof) != nil {
				t.Fatal("missing mixed native predecessor")
			}
			baselines[scope] = proof
		}
		registerServeCompilationInputs(t, ctx, dir, config, inputs)
		candidate := changed
		if version == 3 {
			candidate = original
		}
		request := map[string]any{"tenantId": inputs.TenantID, "resourceId": inputs.ResourceID, "expectedRevision": strconv.FormatUint(previous.Revision, 10), "candidate": candidate}
		code, raw := serveTestRequest(t, ctx, first, http.MethodPost, "/v1/intent:preview", []byte(testJSON(t, request)), true)
		var preview v1.PreviewIntentResponse
		if code != http.StatusOK || protojson.Unmarshal(raw, &preview) != nil {
			t.Fatalf("mixed native successor preview: %d %s", code, raw)
		}
		delete(request, "candidate")
		request["intentJson"], request["planHash"] = candidate, preview.PlanHash
		request["requestId"], request["idempotencyKey"] = "mixed-native-version-"+label, "mixed-native-version-"+label
		code, raw = serveTestRequest(t, ctx, second, http.MethodPost, "/v1/intent:submit", []byte(testJSON(t, request)), true)
		var commit v1.SubmitIntentResponse
		if code != http.StatusOK || protojson.Unmarshal(raw, &commit) != nil || commit.Revision != version {
			t.Fatalf("mixed native successor commit: %d %s", code, raw)
		}
		query := "?tenantId=tenant-a&resourceId=policy&workId=" + commit.WorkId
		code, raw = serveTestRequest(t, ctx, first, http.MethodGet, "/v1/commit-work/artifact"+query, nil, false)
		var artifact v1.GetCommitWorkArtifactResponse
		if code != http.StatusOK || protojson.Unmarshal(raw, &artifact) != nil || artifact.PlanHash != preview.PlanHash {
			t.Fatal("mixed native successor artifact unavailable")
		}
		release := domain.RouteStageRelease{ResourceID: inputs.ResourceID, WorkID: commit.WorkId, Revision: version, InputGeneration: inputs.Generation, PlanHash: preview.PlanHash, ArtifactDigest: artifact.ArtifactDigest}
		live := 0
		for scope, proof := range baselines {
			p := proof.Receipt.Permit
			if !p.ValidAt(time.Now()) {
				continue
			}
			_, err := nodes.authorized[scope][0].ClaimRouteStage(ctx, &v1.ClaimRouteStageRequest{Permit: []byte(testJSON(t, p))})
			if err == nil || !p.ValidAt(time.Now()) {
				t.Fatal("live old mixed assignment remained writable")
			}
			live++
		}
		if version == 2 && live == 0 {
			t.Fatal("mixed successor fencing requires a live prior permit")
		}
		writeServeTestFile(t, marker+"-published", []byte("published\n"))
		if version == 2 {
			recoverMixedNativeSuccessor(t, ctx, dir, config, store, replicas, release, first, second)
		}
		type receivedStage struct {
			permit           domain.RouteStagePermit
			issued, received int64
		}
		stages := map[string]receivedStage{}
		waitServeTestWithin(t, ctx, nil, 65*time.Second, "all mixed successor native receipts", func() bool {
			for _, scope := range []domain.NodeRecoveryScope{mixedLinuxScope, mixedPFScope} {
				rows, err := store.Get(ctx, root(scope)+"current/", clientv3.WithPrefix())
				if err != nil {
					return false
				}
				key := signers.linux
				if scope == mixedPFScope {
					key = signers.pf
				}
				signer := domain.NodeRecoverySigner{Scope: scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
				for _, row := range rows.Kvs {
					var current struct{ Permit domain.RouteStagePermit }
					if json.Unmarshal(row.Value, &current) != nil {
						t.Fatal("invalid native successor head")
					}
					p := current.Permit
					if p.Assignment.Release != release {
						continue
					}
					if !p.Valid() || p.Assignment.Fence != version || p.AttemptFence != uint64(row.Version) || p.Assignment.VerifyPredecessor(baselines[scope], signer) != nil {
						t.Fatal("native successor detached from its exact signed predecessor")
					}
					result, err := store.Get(ctx, root(scope)+"receipts/"+enc(p.OperationID))
					if err != nil || len(result.Kvs) == 0 {
						continue
					}
					var proof domain.SignedRouteStageReceipt
					receipt := result.Kvs[0]
					if len(result.Kvs) != 1 || receipt.Version != 1 || json.Unmarshal(receipt.Value, &proof) != nil || proof.Verify(p, signer) != nil || receipt.CreateRevision <= row.ModRevision {
						t.Fatal("mixed native successor receipt mismatch")
					}
					stages[p.Target.StepID] = receivedStage{p, row.ModRevision, receipt.CreateRevision}
				}
			}
			return len(stages) == 8
		})
		for _, stage := range stages {
			for _, pin := range stage.permit.Prerequisites {
				dependency := stages[pin.Identity.StepID]
				if dependency.received == 0 || pin.AssignmentFence != version || pin.ReadyRevision < dependency.received || pin.ReadyRevision >= stage.issued {
					t.Fatal("native successor bypassed its own signed stage dependencies")
				}
			}
		}
		for _, browser := range []*http.Client{first, second} {
			code, raw = serveTestRequest(t, ctx, browser, http.MethodGet, "/v1/commit-work"+query, nil, false)
			var work v1.GetCommitWorkResponse
			if code != http.StatusOK || protojson.Unmarshal(raw, &work) != nil || work.GetRoutedInstallation().GetPhase() != v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED {
				t.Fatalf("mixed native successor Work: %d %s", code, raw)
			}
			for _, node := range work.GetRoutedInstallation().GetNodes() {
				if node.GetConfirmedRevision() != version {
					t.Fatal("mixed successor lost native waterline")
				}
			}
		}
		for path, value := range retained {
			if !bytes.Equal(read(path), value) {
				t.Fatal("mixed successor rewrote an old native signature")
			}
		}
		remember()
		writeServeTestFile(t, marker+"-confirmed", []byte("confirmed\n"))
		waitServeTestWithin(t, ctx, nil, 15*time.Second, "mixed successor dual-stack packets", func() bool { _, err := os.Stat(marker + "-packets"); return err == nil })
		previous = release
	}
	t.Log("same native Linux/PF topology completed formally scheduled 1→2→3 with exact signed predecessors, version-scoped dependency evidence and retained receipts; packet/session results are supplied by the private forwarding fixture")
}

func recoverMixedNativeSuccessor(t *testing.T, ctx context.Context, dir string, config serveConfig, store *clientv3.Client,
	replicas routedSchedulingReplicas, release domain.RouteStageRelease,
	browsers ...*http.Client,
) {
	t.Helper()
	var interrupted domain.RouteStagePermit
	waitServeTestWithin(t, ctx, nil, 50*time.Second, "killed successor Linux activation", func() bool {
		return readAuthorizeInput("/tmp/mixed-upgrade-2-unsigned.json", &interrupted, 32<<10) == nil
	})
	if interrupted.Assignment.Release != release || interrupted.Assignment.Fence != 2 || interrupted.Target.Stage != domain.ActivateIngress || !interrupted.ValidAt(time.Now()) {
		t.Fatal("invalid successor interruption window")
	}
	assertWaterlines := func() {
		t.Helper()
		for _, scope := range []domain.NodeRecoveryScope{mixedLinuxScope, mixedPFScope} {
			r, err := store.Get(ctx, mixedStagePrefix(config.ETCD.Root, scope)+"activated")
			var proof domain.SignedRouteStageReceipt
			want := uint64(1)
			if scope == mixedPFScope {
				want = 2
			}
			if err != nil || len(r.Kvs) != 1 || json.Unmarshal(r.Kvs[0].Value, &proof) != nil || proof.Receipt.Permit.Assignment.Release.Revision != want {
				t.Fatal("unsigned successor fabricated native confirmation")
			}
		}
	}
	assertWaterlines()
	for _, browser := range browsers {
		code, raw := serveTestRequest(t, ctx, browser, http.MethodGet, "/v1/commit-work?tenantId=tenant-a&resourceId=policy&workId="+release.WorkID, nil, false)
		var work v1.GetCommitWorkResponse
		if code != http.StatusOK || protojson.Unmarshal(raw, &work) != nil || work.GetRoutedInstallation().GetPhase() != v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_PARTIAL {
			t.Fatalf("unsigned successor Work: %d %s", code, raw)
		}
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
	writeServeTestFile(t, "/tmp/mixed-upgrade-2-offline", []byte("offline\n"))
	expiry, _ := time.Parse(time.RFC3339Nano, interrupted.ExpiresAt)
	timer := time.NewTimer(time.Until(expiry) + 150*time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	writeServeTestFile(t, "/tmp/mixed-upgrade-2-expired", []byte("expired\n"))
	waitServeTestWithin(t, ctx, nil, 15*time.Second, "mixed successor owned inverse", func() bool { _, err := os.Stat("/tmp/mixed-upgrade-2-restored"); return err == nil })
	assertWaterlines()
	for i, replica := range replicas.configs {
		startServeTestReplica(t, ctx, dir, replica, replicas.addresses[i])
	}
	writeServeTestFile(t, "/tmp/mixed-upgrade-2-authority", []byte("online\n"))
}

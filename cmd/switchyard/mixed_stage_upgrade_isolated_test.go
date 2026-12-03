//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// Real publication, two coordinators, mTLS and etcd; the node signatures below
// are explicit fixtures, not evidence of native replacement or packet routing.
func verifyMixedStageRevisions(t *testing.T, ctx context.Context, dir string, config serveConfig, store *clientv3.Client,
	first, second *http.Client, signers mixedReleaseSigners, nodes mixedStageNodeClients,
	inputs domain.CompilationInputs, original []byte, initial domain.RouteStageRelease,
) {
	t.Helper()
	root := func(scope domain.NodeRecoveryScope) string { return mixedStagePrefix(config.ETCD.Root, scope) }
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	read := func(key string) []byte {
		t.Helper()
		result, err := store.Get(ctx, key)
		if err != nil || len(result.Kvs) != 1 {
			t.Fatalf("missing immutable stage record %s: %v", key, err)
		}
		return bytes.Clone(result.Kvs[0].Value)
	}
	retained := make(map[string][]byte)
	oldPermits := make(map[domain.NodeRecoveryScope]domain.RouteStagePermit)
	baselines := make(map[domain.NodeRecoveryScope]domain.SignedRouteStageReceipt)
	for _, scope := range []domain.NodeRecoveryScope{mixedLinuxScope, mixedPFScope} {
		var proof domain.SignedRouteStageReceipt
		if json.Unmarshal(read(root(scope)+"activated"), &proof) != nil {
			t.Fatal("invalid fixture baseline")
		}
		baselines[scope] = proof
		oldPermits[scope] = proof.Receipt.Permit
		rows, err := store.Get(ctx, root(scope)+"receipts/", clientv3.WithPrefix())
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range rows.Kvs {
			retained[string(row.Key)] = bytes.Clone(row.Value)
		}
	}
	previous := initial
	publish := func(candidate []byte) domain.RouteStageRelease {
		t.Helper()
		inputs.Generation++
		registerServeCompilationInputs(t, ctx, dir, config, inputs)
		request := map[string]any{"tenantId": inputs.TenantID, "resourceId": inputs.ResourceID,
			"expectedRevision": strconv.FormatUint(previous.Revision, 10), "candidate": candidate}
		code, raw := serveTestRequest(t, ctx, first, http.MethodPost, "/v1/intent:preview", []byte(testJSON(t, request)), true)
		var preview v1.PreviewIntentResponse
		if code != http.StatusOK || protojson.Unmarshal(raw, &preview) != nil {
			t.Fatalf("staged replacement preview: %d %s", code, raw)
		}
		delete(request, "candidate")
		request["intentJson"], request["planHash"] = candidate, preview.PlanHash
		id := "mixed-stage-version-" + strconv.FormatUint(previous.Revision+1, 10)
		request["requestId"], request["idempotencyKey"] = id, id
		code, raw = serveTestRequest(t, ctx, second, http.MethodPost, "/v1/intent:submit", []byte(testJSON(t, request)), true)
		var result v1.SubmitIntentResponse
		if code != http.StatusOK || protojson.Unmarshal(raw, &result) != nil || result.Revision != previous.Revision+1 {
			t.Fatalf("staged replacement commit: %d %s", code, raw)
		}
		query := "?tenantId=tenant-a&resourceId=policy&workId=" + result.WorkId
		code, raw = serveTestRequest(t, ctx, first, http.MethodGet, "/v1/commit-work/artifact"+query, nil, false)
		var artifact v1.GetCommitWorkArtifactResponse
		if code != http.StatusOK || protojson.Unmarshal(raw, &artifact) != nil || artifact.PlanHash != preview.PlanHash {
			t.Fatal("replacement artifact changed")
		}
		return domain.RouteStageRelease{ResourceID: inputs.ResourceID, WorkID: result.WorkId, Revision: result.Revision,
			InputGeneration: inputs.Generation, PlanHash: preview.PlanHash, ArtifactDigest: artifact.ArtifactDigest}
	}
	wait := func(scope domain.NodeRecoveryScope, stage domain.NativeStage, release domain.RouteStageRelease) domain.RouteStagePermit {
		t.Helper()
		var p domain.RouteStagePermit
		waitServeTestWithin(t, ctx, nil, 15*time.Second, "replacement revision "+strconv.FormatUint(release.Revision, 10)+" "+scope.NodeID+" "+string(stage), func() bool {
			rows, err := store.Get(ctx, root(scope)+"current/", clientv3.WithPrefix())
			if err != nil {
				return false
			}
			for _, row := range rows.Kvs {
				var current struct{ Permit domain.RouteStagePermit }
				if json.Unmarshal(row.Value, &current) != nil || !current.Permit.Valid() {
					t.Fatal("invalid current staged operation")
				}
				if current.Permit.Target.Stage == stage && current.Permit.Assignment.Release == release {
					p = current.Permit
					if p.AttemptFence != uint64(row.Version) {
						t.Fatal("replacement attempt lost its monotonic head version")
					}
					return true
				}
			}
			return false
		})
		key := signers.linux
		if scope == mixedPFScope {
			key = signers.pf
		}
		signer := domain.NodeRecoverySigner{Scope: scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
		if p.Assignment.Fence != release.Revision || p.Assignment.VerifyPredecessor(baselines[scope], signer) != nil {
			t.Fatal("replacement detached from the exact last confirmed activation")
		}
		return p
	}
	checkWork := func(release domain.RouteStageRelease, confirmed uint64) {
		t.Helper()
		for _, browser := range []*http.Client{first, second} {
			code, raw := serveTestRequest(t, ctx, browser, http.MethodGet, "/v1/commit-work?tenantId=tenant-a&resourceId=policy&workId="+release.WorkID, nil, false)
			var result v1.GetCommitWorkResponse
			if code != http.StatusOK || protojson.Unmarshal(raw, &result) != nil || result.GetRoutedInstallation().GetDesiredRevision() != release.Revision || len(result.GetRoutedInstallation().GetNodes()) != 2 {
				t.Fatalf("replacement Work unavailable: %d %s", code, raw)
			}
			for _, node := range result.GetRoutedInstallation().GetNodes() {
				if node.GetConfirmedRevision() != confirmed {
					t.Fatalf("replacement erased or fabricated native confirmation: %s", raw)
				}
			}
		}
	}
	complete := func(p domain.RouteStagePermit) {
		t.Helper()
		machine := nodes.authorized[p.Target.Scope][int(p.Assignment.Release.Revision%2)]
		claimed, err := machine.ClaimRouteStage(ctx, &v1.ClaimRouteStageRequest{Permit: []byte(testJSON(t, p))})
		if err != nil {
			t.Fatalf("replacement claim: %v", err)
		}
		if _, _, err := compiler.VerifyStagedRoutePermit(claimed.Artifact, p, time.Now()); err != nil {
			t.Fatal(err)
		}
		key := signers.linux
		if p.Target.Scope == mixedPFScope {
			key = signers.pf
		}
		signed, err := domain.SignRouteStageReceipt(domain.RouteStageReceipt{SchemaVersion: domain.RouteStageReceiptVersion, Permit: p,
			ObservedAt: time.Now().UTC().Format(time.RFC3339Nano), ObservationDigest: serveTestDigest([]byte("fixture-replacement:" + p.OperationID)),
			JournalDigest: serveTestDigest([]byte("fixture-journal:" + p.OperationID))}, key)
		if err != nil {
			t.Fatal(err)
		}
		raw := []byte(testJSON(t, signed))
		if _, err := machine.RecordRouteStageReceipt(ctx, &v1.RecordRouteStageReceiptRequest{SignedReceipt: raw}); err != nil {
			t.Fatalf("replacement result: %v", err)
		}
		retained[root(p.Target.Scope)+"receipts/"+enc(p.OperationID)] = raw
		if p.Target.Stage == domain.ActivateIngress {
			baselines[p.Target.Scope] = signed
		}
	}
	install := func(release domain.RouteStageRelease) {
		t.Helper()
		for _, scope := range []domain.NodeRecoveryScope{mixedLinuxScope, mixedPFScope} {
			for _, phase := range []domain.NativeStage{domain.PrepareEgress, domain.PrepareReturn, domain.ProtectIngress} {
				complete(wait(scope, phase, release))
			}
		}
		pf := wait(mixedPFScope, domain.ActivateIngress, release)
		if release.Revision == 2 {
			assertMixedSignedFailureInWork(t, ctx, first, nodes.authorized[mixedPFScope][0], pf, signers.pf)
		}
		complete(pf)
		complete(wait(mixedLinuxScope, domain.ActivateIngress, release))
		checkWork(release, release.Revision)
	}
	changed := bytes.Replace(original, []byte(`"id":"tunnel"`), []byte(`"id":"tunnel-version-two"`), 1)
	if bytes.Equal(changed, original) {
		t.Fatal("replacement fixture did not change its policy")
	}
	for _, candidate := range [][]byte{changed, original} {
		next := publish(candidate)
		wait(mixedLinuxScope, domain.PrepareReturn, next)
		checkWork(next, previous.Revision)
		for scope, old := range oldPermits {
			if !old.ValidAt(time.Now()) {
				t.Fatal("the old-claim check needs a still-live permit")
			}
			if _, err := nodes.authorized[scope][0].ClaimRouteStage(ctx, &v1.ClaimRouteStageRequest{Permit: []byte(testJSON(t, old))}); status.Code(err) != codes.Unavailable && status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("old activation authorized a new write: %v", err)
			}
		}
		install(next)
		for scope, proof := range baselines {
			oldPermits[scope] = proof.Receipt.Permit
		}
		previous = next
	}
	// Abandon a newer assignment while its native result is still absent.
	abandoned := publish(changed)
	var pending []domain.RouteStagePermit
	for _, scope := range []domain.NodeRecoveryScope{mixedLinuxScope, mixedPFScope} {
		pending = append(pending, wait(scope, domain.PrepareEgress, abandoned))
	}
	checkWork(abandoned, previous.Revision)
	previous = abandoned
	rollback := publish(original)
	for _, p := range pending {
		if !p.ValidAt(time.Now()) {
			t.Fatal("the abandoned-claim check needs a still-live permit")
		}
		if _, err := nodes.authorized[p.Target.Scope][1].ClaimRouteStage(ctx, &v1.ClaimRouteStageRequest{Permit: []byte(testJSON(t, p))}); status.Code(err) != codes.Unavailable && status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("abandoned assignment remained writable: %v", err)
		}
	}
	install(rollback)
	for key, raw := range retained {
		if !bytes.Equal(read(key), raw) {
			t.Fatal("replacement rewrote an immutable native signature")
		}
	}
	t.Log("two real coordinators accepted fixture-signed staged revisions 1, 2, 3 and 5, retained revision 3 across abandoned assignment 4, rejected old claims and preserved every prior receipt; native replacement is not claimed")
}

func assertMixedSignedFailureInWork(t *testing.T, ctx context.Context, browser *http.Client,
	machine v1.RoutedReceiptServiceClient, permit domain.RouteStagePermit, key ed25519.PrivateKey,
) {
	t.Helper()
	failure := domain.OPNsenseActivationCheckpoint
	observation := time.Now().UTC().Format(time.RFC3339Nano)
	signed, err := domain.SignRouteStageReceipt(domain.RouteStageReceipt{SchemaVersion: domain.RouteStageReceiptVersion,
		Permit: permit, ObservedAt: observation, FailureCode: failure, FailureSummary: domain.OPNsenseActivationFailureSummary(failure)}, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := machine.RecordRouteStageReceipt(ctx, &v1.RecordRouteStageReceiptRequest{SignedReceipt: []byte(testJSON(t, signed))}); err != nil {
		t.Fatal(err)
	}
	code, raw := serveTestRequest(t, ctx, browser, http.MethodGet,
		"/v1/commit-work?tenantId=tenant-a&resourceId=policy&workId="+permit.Assignment.Release.WorkID, nil, false)
	var current v1.GetCommitWorkResponse
	if code != http.StatusOK || protojson.Unmarshal(raw, &current) != nil {
		t.Fatalf("Work lookup failed: %d %s", code, raw)
	}
	for _, stage := range current.GetRoutedInstallation().GetStages() {
		if stage.GetNodeId() == permit.Target.Scope.NodeID && stage.GetStage() == string(domain.ActivateIngress) &&
			stage.GetState() == "failed" && stage.GetFailureCode() == failure && stage.GetFailureAt() == observation &&
			stage.GetObservedAt() == "" {
			return
		}
	}
	t.Fatalf("Work hid the signed OPNsense failure: %s", raw)
}

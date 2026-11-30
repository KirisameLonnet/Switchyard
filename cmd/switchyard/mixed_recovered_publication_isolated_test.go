//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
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

func verifyMixedRecoveredPublication(t *testing.T, ctx context.Context, dir string, old serveConfig,
	recovery recoveryReservationConfig, restored *clientv3.Client, provider testProviderTLS, signers mixedReleaseSigners,
	nodes mixedStageNodeClients, first, second *http.Client, replicas routedSchedulingReplicas,
	inputs domain.CompilationInputs, original []byte, presealed ...*mixedRecoverySeal,
) {
	t.Helper()
	native, socket, ca := startServeTestKratosVariant(t, ctx, dir, recovery.KratosDSN, provider, nil)
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	keyFile, sealFile := filepath.Join(dir, "route-recovered-bootstrap.key"), filepath.Join(dir, "route-recovered-bootstrap.json")
	writeServeTestFile(t, keyFile, key)
	clear(key)
	writeServeTestJSON(t, sealFile, bootstrapConfig{AdminSocket: socket, PostgresDSN: recovery.ProductDSN, RequestKeyFile: keyFile})
	if out, err := exec.CommandContext(ctx, "/tmp/switchyard", "init-admin", "--config", sealFile, "--seal").CombinedOutput(); err != nil {
		t.Fatalf("seal mixed restored identity: %v %s", err, out)
	}
	recovery.RestoredKratos = recoveryKratos{Endpoint: "https://" + native, CAPEM: string(ca) + old.Ory.CAPEM}
	file := filepath.Join(dir, "route-activate.json")
	writeServeTestJSON(t, file, recovery)
	run := func(command string) []byte {
		t.Helper()
		out, err := exec.CommandContext(ctx, "/tmp/switchyard", command, "--config", file).Output()
		if err != nil {
			if failed, ok := err.(*exec.ExitError); ok {
				t.Fatalf("mixed %s: %v %s", command, err, failed.Stderr)
			}
			t.Fatalf("mixed %s: %v %s", command, err, out)
		}
		return bytes.TrimSpace(out)
	}
	for _, replica := range replicas.processes {
		if err := replica.Signal(syscall.SIGSTOP); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = replica.Signal(syscall.SIGCONT) })
	}
	prepared := run("stage-recovered-writer")
	if actual := run("activate-recovered-authority"); !bytes.Equal(actual, prepared) {
		t.Fatal("mixed activation changed the staged writer")
	}
	if actual := run("activate-recovered-authority"); !bytes.Equal(actual, prepared) {
		t.Fatal("mixed activation did not replay")
	}
	if mixedNativeTakeover() {
		if len(presealed) == 0 {
			t.Fatal("missing native recovery seal")
		}
		restartMixedRetiredIntent(t, ctx, dir, presealed[0], old)
	}
	for _, replica := range replicas.processes {
		if err := replica.Signal(syscall.SIGCONT); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := nodes.authorized[mixedLinuxScope][0].CurrentRouteStage(ctx, &v1.CurrentRouteStageRequest{Stage: string(domain.ActivateIngress)}); status.Code(err) != codes.FailedPrecondition && status.Code(err) != codes.Unavailable {
		t.Fatalf("resumed old controller escaped the independent successor: %v", err)
	}
	for _, replica := range replicas.processes {
		if err := replica.Kill(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-replica.done:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	authorityTLS, err := etcdClientTLS(old.Recovery.ETCD)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := connectETCD(old.Recovery.ETCD.Endpoints, authorityTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer authority.Close()
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	issued := old.Recovery.HeadKey + "/epochs/" + enc(recovery.NextEpoch)
	readonly := serveTestReadOnlyRecoveredAuthority(t, ctx, dir, authority, old.Recovery.ETCD, old.Recovery.HeadKey, issued)
	proofs := make(map[domain.NodeRecoveryScope]domain.SignedRouteTakeover)
	for _, scope := range []domain.NodeRecoveryScope{mixedLinuxScope, mixedPFScope} {
		path := old.Recovery.HeadKey + "/successors/" + enc(old.Recovery.Epoch) + "/node-takeover/routes/receipt/" +
			enc(scope.TenantID) + "/" + enc(scope.NodeID) + "/" + enc(scope.NamespaceID)
		if _, err := authority.RoleGrantPermission(ctx, "independent-runtime-read", path, "", clientv3.PermissionType(clientv3.PermRead)); err != nil {
			t.Fatal(err)
		}
		rows, err := authority.Get(ctx, path)
		var proof domain.SignedRouteTakeover
		if err != nil || len(rows.Kvs) != 1 || json.Unmarshal(rows.Kvs[0].Value, &proof) != nil {
			t.Fatalf("scoped takeover receipt unavailable: %s %v", path, err)
		}
		proofs[scope] = proof
	}
	configs := replicas.configs
	for i := range configs {
		next := &configs[i]
		next.ETCD, next.Postgres.DSN, next.Recovery.ETCD = recovery.RestoredIntent, recovery.ProductDSN, readonly
		next.Recovery.Epoch = recovery.NextEpoch
		next.Ory.Whoami, next.Ory.CAPEM, next.BootstrapSocket = recovery.RestoredKratos.Endpoint, recovery.RestoredKratos.CAPEM, socket
		startServeTestReplica(t, ctx, dir, *next, replicas.addresses[i])
	}
	if mixedNativeTakeover() {
		writeServeTestFile(t, "/tmp/mixed-native-authority-active", []byte("active\n"))
	}
	if mixedNativeTakeover() {
		retired := configs[0]
		retired.HTTPListen = replicas.addresses[0]
		retired.ETCD.CertFile, retired.ETCD.KeyFile = old.ETCD.CertFile, old.ETCD.KeyFile
		file := filepath.Join(dir, "retired-writer-successor-config.json")
		writeServeTestJSON(t, file, retired)
		out, err := exec.CommandContext(ctx, "/tmp/switchyard", "serve", "--config", file).CombinedOutput()
		if err == nil || !bytes.Contains(out, []byte("recovery authority:")) {
			t.Fatalf("old writer credential adopted the new epoch: %v %s", err, out)
		}
		t.Log("actual successor startup rejected the original writer certificate even with the new epoch, restored endpoint and valid read-only authority configuration")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	first.Jar, second.Jar = jar, jar
	action, csrf := serveTestLoginFlow(t, ctx, first)
	password, err := os.ReadFile("/tmp/password")
	if err != nil {
		t.Fatal(err)
	}
	credentials := []byte(testJSON(t, map[string]string{"method": "password", "identifier": "local-admin", "password": string(password), "csrf_token": csrf}))
	clear(password)
	code, raw := serveTestRequest(t, ctx, second, http.MethodPost, action, credentials, true)
	clear(credentials)
	if code != http.StatusOK {
		t.Fatalf("mixed recovered login: %d %s", code, raw)
	}
	if mixedNativeTakeover() {
		inputs = mixedUpgradeInputs(t, ctx, inputs, 2)
	} else {
		inputs.Generation++
	}
	registerServeCompilationInputs(t, ctx, dir, configs[0], inputs)
	candidate := bytes.Replace(original, []byte(`"id":"tunnel"`), []byte(`"id":"recovered-policy"`), 1)
	if mixedNativeTakeover() {
		candidate = bytes.Replace(original, []byte(`"id":"mixed-ipv4"`), []byte(`"id":"mixed-ipv4-recovered"`), 1)
	}
	if bytes.Equal(candidate, original) {
		t.Fatal("the recovered publication needs a new policy")
	}
	request := map[string]any{"tenantId": inputs.TenantID, "resourceId": inputs.ResourceID, "expectedRevision": "1", "candidate": candidate}
	code, raw = serveTestRequest(t, ctx, first, http.MethodPost, "/v1/intent:preview", []byte(testJSON(t, request)), true)
	var preview v1.PreviewIntentResponse
	if code != http.StatusOK || protojson.Unmarshal(raw, &preview) != nil {
		t.Fatalf("mixed recovered preview: %d %s", code, raw)
	}
	delete(request, "candidate")
	request["intentJson"], request["planHash"] = candidate, preview.PlanHash
	request["requestId"], request["idempotencyKey"] = "recovered-mixed-publication", "recovered-mixed-publication"
	code, raw = serveTestRequest(t, ctx, second, http.MethodPost, "/v1/intent:submit", []byte(testJSON(t, request)), true)
	var result v1.SubmitIntentResponse
	if code != http.StatusOK || protojson.Unmarshal(raw, &result) != nil || result.Revision != 2 {
		t.Fatalf("mixed recovered commit: %d %s", code, raw)
	}
	if mixedNativeTakeover() {
		writeServeTestFile(t, "/tmp/mixed-native-recovered-published", []byte("published\n"))
	}
	checkConfirmed := func(expected map[string]uint64) {
		t.Helper()
		for _, browser := range []*http.Client{first, second} {
			code, raw := serveTestRequest(t, ctx, browser, http.MethodGet, "/v1/commit-work?tenantId=tenant-a&resourceId=policy&workId="+result.WorkId, nil, false)
			var work v1.GetCommitWorkResponse
			if code != http.StatusOK || protojson.Unmarshal(raw, &work) != nil || len(work.GetRoutedInstallation().GetNodes()) != 2 {
				t.Fatalf("recovered pending mixed Work: %d %s", code, raw)
			}
			for _, node := range work.GetRoutedInstallation().GetNodes() {
				if node.GetConfirmedRevision() != expected[node.GetNodeId()] {
					t.Fatalf("recovery erased or fabricated confirmation: %s", raw)
				}
			}
		}
	}
	checkConfirmed(map[string]uint64{mixedLinuxScope.NodeID: 1, mixedPFScope.NodeID: 1})
	if mixedNativeTakeover() {
		writeServeTestFile(t, "/tmp/mixed-native-recovered-pending-checked", []byte("checked\n"))
	}
	complete := func(scope domain.NodeRecoveryScope, phase domain.NativeStage) {
		t.Helper()
		var p domain.RouteStagePermit
		timeout := 12 * time.Second
		if mixedNativeTakeover() {
			timeout = 60 * time.Second
		}
		waitServeTestWithin(t, ctx, nil, timeout, "recovered "+scope.NodeID+" "+string(phase), func() bool {
			rows, err := restored.Get(ctx, mixedStagePrefix(recovery.IntentRoot, scope)+"current/", clientv3.WithPrefix())
			if err != nil {
				return false
			}
			for _, row := range rows.Kvs {
				var current struct{ Permit domain.RouteStagePermit }
				if json.Unmarshal(row.Value, &current) != nil {
					t.Fatal("invalid recovered current operation")
				}
				if current.Permit.Assignment.Release.WorkID == result.WorkId && current.Permit.Target.Stage == phase {
					p = current.Permit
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
		proof := proofs[scope]
		if p.Assignment.Epoch != recovery.NextEpoch || p.Assignment.Fence != 2 || p.AttemptFence < 2 || !mixedNativeTakeover() && p.AttemptFence != 2 ||
			p.Assignment.VerifyTakeoverPredecessor(proof.Measurement.Challenge.Source.Measurement.Challenge.Activation, proof, signer) != nil {
			t.Fatal("post-takeover stage lost its signed predecessor or monotonic fence")
		}
		if mixedNativeTakeover() {
			waitServeTestWithin(t, ctx, nil, 60*time.Second, "actual recovered native signature "+scope.NodeID+" "+string(phase), func() bool {
				rows, err := restored.Get(ctx, mixedStagePrefix(recovery.IntentRoot, scope)+"current/"+enc(p.Target.StepID))
				var current struct{ Permit domain.RouteStagePermit }
				if err != nil || len(rows.Kvs) != 1 || json.Unmarshal(rows.Kvs[0].Value, &current) != nil {
					return false
				}
				p = current.Permit
				receipt, err := restored.Get(ctx, mixedStagePrefix(recovery.IntentRoot, scope)+"receipts/"+enc(p.OperationID))
				if err != nil || len(receipt.Kvs) == 0 {
					return false
				}
				var signed domain.SignedRouteStageReceipt
				if len(receipt.Kvs) != 1 || json.Unmarshal(receipt.Kvs[0].Value, &signed) != nil || signed.Verify(p, signer) != nil ||
					p.Assignment.Release.WorkID != result.WorkId || p.Assignment.VerifyTakeoverPredecessor(proof.Measurement.Challenge.Source.Measurement.Challenge.Activation, proof, signer) != nil ||
					receipt.Kvs[0].Version != 1 || receipt.Kvs[0].CreateRevision <= rows.Kvs[0].ModRevision {
					t.Fatal("recovered actual native signature changed its target or history")
				}
				return true
			})
			t.Logf("actual recovered native stage: node=%s stage=%s attempt=%d epoch=%s", scope.NodeID, phase, p.AttemptFence, p.Assignment.Epoch)
			return
		}
		replica := 0
		if phase == domain.ActivateIngress {
			replica = 1
		}
		machine := nodes.authorized[scope][replica]
		claimed, err := machine.ClaimRouteStage(ctx, &v1.ClaimRouteStageRequest{Permit: []byte(testJSON(t, p))})
		if err != nil {
			t.Fatalf("recovered stage claim: %v", err)
		}
		if _, _, err := compiler.VerifyStagedRoutePermit(claimed.Artifact, p, time.Now()); err != nil {
			t.Fatal(err)
		}
		signed, err := domain.SignRouteStageReceipt(domain.RouteStageReceipt{SchemaVersion: domain.RouteStageReceiptVersion, Permit: p,
			ObservedAt: time.Now().UTC().Format(time.RFC3339Nano), ObservationDigest: serveTestDigest([]byte("recovered-native-fixture:" + p.OperationID)),
			JournalDigest: serveTestDigest([]byte("recovered-journal-fixture:" + p.OperationID))}, key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := machine.RecordRouteStageReceipt(ctx, &v1.RecordRouteStageReceiptRequest{SignedReceipt: []byte(testJSON(t, signed))}); err != nil {
			t.Fatalf("recovered stage result: %v", err)
		}
	}
	for _, scope := range []domain.NodeRecoveryScope{mixedLinuxScope, mixedPFScope} {
		for _, phase := range []domain.NativeStage{domain.PrepareEgress, domain.PrepareReturn, domain.ProtectIngress} {
			complete(scope, phase)
		}
	}
	complete(mixedPFScope, domain.ActivateIngress)
	if !mixedNativeTakeover() {
		checkConfirmed(map[string]uint64{mixedLinuxScope.NodeID: 1, mixedPFScope.NodeID: 2})
	}
	complete(mixedLinuxScope, domain.ActivateIngress)
	for _, browser := range []*http.Client{first, second} {
		code, raw := serveTestRequest(t, ctx, browser, http.MethodGet, "/v1/commit-work?tenantId=tenant-a&resourceId=policy&workId="+result.WorkId, nil, false)
		var work v1.GetCommitWorkResponse
		if code != http.StatusOK || protojson.Unmarshal(raw, &work) != nil || len(work.GetRoutedInstallation().GetNodes()) != 2 {
			t.Fatalf("recovered mixed Work: %d %s", code, raw)
		}
		for _, node := range work.GetRoutedInstallation().GetNodes() {
			if node.GetConfirmedRevision() != result.Revision {
				t.Fatalf("recovered mixed Work lost confirmation: %s", raw)
			}
		}
	}
	if mixedNativeTakeover() {
		writeServeTestFile(t, "/tmp/mixed-native-recovered-confirmed", []byte("confirmed\n"))
		waitServeTestWithin(t, ctx, nil, 40*time.Second, "actual recovered dual-stack traffic", func() bool { _, err := os.Stat("/tmp/mixed-native-recovered-packets"); return err == nil })
		t.Log("actual original cluster SIGKILL, paired restore, Linux/PF durable takeover, original cluster and controllers resurrection rejection, independent activation and subsequent formal native publication passed in the same topology")
		return
	}
	t.Log("actual independent activation, resumed old serve rejection, fresh recovered login, formal mixed revision " + strconv.FormatUint(result.Revision, 10) + " publication and eight fixture-signed stages passed; native handoff and replacement remain separate acceptance")
}

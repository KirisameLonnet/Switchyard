//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/adapters/etcd"
)

const isolatedRecoveredRuntimeUser = "reserve-matching-runtime"

func serveTestUseRecoveredRuntime(t *testing.T, ctx context.Context, dir string, config *recoveryReservationConfig, target *clientv3.Client) {
	t.Helper()
	const role = "recovered-controller"
	if _, err := target.RoleAdd(ctx, role); err != nil {
		t.Fatal(err)
	}
	root := config.IntentRoot
	if _, err := target.RoleGrantPermission(ctx, role, root+"/authority/writer-head", "", clientv3.PermissionType(clientv3.PermRead)); err != nil {
		t.Fatal(err)
	}
	tenants := root + "/tenants/"
	if _, err := target.RoleGrantPermission(ctx, role, tenants, clientv3.GetPrefixRangeEnd(tenants), clientv3.PermissionType(clientv3.PermReadWrite)); err != nil {
		t.Fatal(err)
	}
	serveTestEtcdUser(t, ctx, target, isolatedRecoveredRuntimeUser, role)
	operator := config.RestoredIntent
	config.RestoredIntentOperator = &operator
	config.RestoredIntent.CertFile = filepath.Join(dir, isolatedRecoveredRuntimeUser+".pem")
	config.RestoredIntent.KeyFile = filepath.Join(dir, isolatedRecoveredRuntimeUser+"-key.pem")
}

func serveTestEtcdUser(t *testing.T, ctx context.Context, client *clientv3.Client, user, role string) {
	t.Helper()
	if _, err := client.UserAddWithOptions(ctx, user, "", &clientv3.UserAddOptions{NoPassword: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.UserGrantRole(ctx, user, role); err != nil {
		t.Fatal(err)
	}
}

func serveTestActivateRecovery(t *testing.T, ctx context.Context, dir string, recovery recoveryReservationConfig, old serveConfig,
	authority, restored *clientv3.Client, browser *http.Client, providerTLS testProviderTLS) {
	t.Helper()
	native, socket, ca := startServeTestRestoredKratos(t, ctx, dir, recovery, providerTLS)
	key := make([]byte, 32)
	rand.Read(key)
	keyPath := filepath.Join(dir, "restored-bootstrap.key")
	writeServeTestFile(t, keyPath, key)
	clear(key)
	seal := filepath.Join(dir, "restored-bootstrap.json")
	writeServeTestJSON(t, seal, bootstrapConfig{AdminSocket: socket, PostgresDSN: recovery.ProductDSN, RequestKeyFile: keyPath})
	if reply, err := exec.CommandContext(ctx, "/tmp/switchyard", "init-admin", "--config", seal, "--seal").CombinedOutput(); err != nil {
		t.Fatalf("could not seal the actual restored admin socket: %v (%s)", err, reply)
	}
	recovery.RestoredKratos = recoveryKratos{Endpoint: "https://" + native, CAPEM: string(ca) + old.Ory.CAPEM}
	config := filepath.Join(dir, "activate-successor.json")
	writeServeTestJSON(t, config, recovery)
	run := func(command string) *exec.Cmd {
		return exec.CommandContext(ctx, "/tmp/switchyard", command, "--config", config)
	}
	refuse := func(command string, expected error) {
		t.Helper()
		if reply, err := run(command).CombinedOutput(); err == nil || !strings.Contains(string(reply), expected.Error()) {
			t.Fatalf("%s accepted unavailable evidence: %v (%s)", command, err, reply)
		}
	}
	const stage, activate = "stage-recovered-writer", "activate-recovered-authority"
	refuse(activate, etcd.ErrRecoveryActivation)
	if _, err := restored.UserGrantRole(ctx, isolatedRecoveredRuntimeUser, "root"); err != nil {
		t.Fatal(err)
	}
	refuse(stage, etcd.ErrRecoveryWriterPermission)
	if _, err := restored.UserRevokeRole(ctx, isolatedRecoveredRuntimeUser, "root"); err != nil {
		t.Fatal(err)
	}
	keyPrefix := recovery.Recovery.HeadKey + "/successors/" + base64.RawURLEncoding.EncodeToString([]byte(recovery.Recovery.Epoch))
	proposal, err := authority.Get(ctx, keyPrefix+"/activation-proposal")
	if err != nil || len(proposal.Kvs) != 0 {
		t.Fatal("an unapproved runtime credential left an activation proposal")
	}
	badProvider := recovery
	badProvider.RestoredKratos.Endpoint = "https://127.0.0.1:4433"
	writeServeTestJSON(t, config, badProvider)
	if reply, err := run(stage).CombinedOutput(); err == nil || !strings.Contains(string(reply), "restored Kratos TLS identity is unavailable") {
		t.Fatalf("stage accepted the actual old provider: %v (%s)", err, reply)
	}
	writeServeTestJSON(t, config, recovery)
	if err := run(stage).Run(); err != nil {
		t.Fatal(err)
	}
	before, err := run(stage).Output()
	var prepared etcd.RecoveryActivation
	if err != nil || json.Unmarshal(before, &prepared) != nil || prepared.Generation != 2 || prepared.NextEpoch != recovery.NextEpoch ||
		len(prepared.HeadDigest) != 64 || len(prepared.NodeEvidence) != 64 {
		t.Fatalf("durable candidate did not resume exact mirror preparation: %v (%s)", err, before)
	}
	mirror, err := restored.Get(ctx, recovery.IntentRoot+"/authority/writer-head")
	if err != nil || len(mirror.Kvs) != 1 || string(mirror.Kvs[0].Value) != prepared.HeadDigest {
		t.Fatal("the restored mirror did not persist the proposed exact head")
	}
	closed, err := authority.Get(ctx, recovery.Recovery.HeadKey)
	var closedHead etcd.WriterHead
	if err != nil || len(closed.Kvs) != 1 || json.Unmarshal(closed.Kvs[0].Value, &closedHead) != nil ||
		closedHead.Epoch != recovery.Recovery.Epoch || closedHead.State != "maintenance" {
		t.Fatal("mirror preparation opened the independent boundary")
	}
	next := old
	next.ETCD, next.Postgres.DSN = recovery.RestoredIntent, recovery.ProductDSN
	next.Ory.Whoami, next.Ory.CAPEM = recovery.RestoredKratos.Endpoint, recovery.RestoredKratos.CAPEM
	next.BootstrapSocket = socket
	next.Recovery.Epoch = recovery.NextEpoch
	const first, second = "127.0.0.1:8445", "127.0.0.1:8446"
	beforeStartup := next
	beforeStartup.HTTPListen = first
	file := filepath.Join(dir, "prepared-runtime.json")
	writeServeTestJSON(t, file, beforeStartup)
	if reply, err := exec.CommandContext(ctx, "/tmp/switchyard", "serve", "--config", file).CombinedOutput(); err == nil ||
		!strings.Contains(string(reply), "recovery authority:") {
		t.Fatalf("a prepared mirror alone opened serve: %v (%s)", err, reply)
	}
	if reply, err := run(activate).CombinedOutput(); err != nil {
		t.Fatalf("actual independent activation failed: %v (%s)", err, reply)
	}
	after, err := run(activate).Output()
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("independent activation did not replay its exact receipt: %v (%s)", err, after)
	}
	issuedKey := recovery.Recovery.HeadKey + "/epochs/" + base64.RawURLEncoding.EncodeToString([]byte(recovery.NextEpoch))
	active, err := authority.Txn(ctx).Then(clientv3.OpGet(recovery.Recovery.HeadKey), clientv3.OpGet(issuedKey),
		clientv3.OpGet(keyPrefix+"/activated")).Commit()
	if err != nil || len(active.Responses) != 3 {
		t.Fatal("could not verify actual independent issuance")
	}
	firstKV := active.Responses[0].GetResponseRange().Kvs[0]
	secondKV := active.Responses[1].GetResponseRange().Kvs[0]
	thirdKV := active.Responses[2].GetResponseRange().Kvs[0]
	if firstKV.ModRevision != secondKV.ModRevision || secondKV.ModRevision != thirdKV.ModRevision ||
		string(secondKV.Value) != prepared.HeadDigest || !bytes.Equal(thirdKV.Value, bytes.TrimSpace(before)) {
		t.Fatal("active head, epoch and activation receipt were not one atomic independent issuance")
	}
	// Independently fence the live controllers with a certificate that can
	// only read the authority head and the newly issued epoch.
	next.Recovery.ETCD = serveTestReadOnlyRecoveredAuthority(t, ctx, dir, authority, next.Recovery.ETCD, recovery.Recovery.HeadKey, issuedKey)
	startServeTestReplica(t, ctx, dir, next, first)
	startServeTestReplica(t, ctx, dir, next, second)
	serveTestRecoveredRequests(t, ctx, first, second, browser, native, ca)
}

func serveTestReadOnlyRecoveredAuthority(t *testing.T, ctx context.Context, dir string, client *clientv3.Client, cfg serveETCD, head, issued string) serveETCD {
	t.Helper()
	const role, user = "independent-runtime-read", "recovery-runtime"
	if _, err := client.RoleAdd(ctx, role); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{head, issued} {
		if _, err := client.RoleGrantPermission(ctx, role, key, "", clientv3.PermissionType(clientv3.PermRead)); err != nil {
			t.Fatal(err)
		}
	}
	serveTestEtcdUser(t, ctx, client, user, role)
	cfg.CertFile, cfg.KeyFile = filepath.Join(dir, user+".pem"), filepath.Join(dir, user+"-key.pem")
	return cfg
}

func serveTestRecoveredRequests(t *testing.T, ctx context.Context, first, second string, old *http.Client,
	native string, ca []byte) {
	t.Helper()
	const readPath = "/v1/current-intent?tenantId=tenant-a&resourceId=policy"
	pem, err := os.ReadFile("/tmp/cert.pem")
	if err != nil {
		t.Fatal(err)
	}
	retired := serveTestClient(t, first, pem, nil)
	retired.Jar = old.Jar
	nativeOld := serveTestClient(t, native, ca, nil)
	nativeOld.Jar = old.Jar
	if status, _ := serveTestRequest(t, ctx, nativeOld, http.MethodGet, "/sessions/whoami", nil, false); status != http.StatusOK {
		t.Fatalf("restored Kratos did not recognize the old native cookie: %d", status)
	}
	if status, _ := serveTestRequest(t, ctx, retired, http.MethodGet, readPath, nil, false); status != http.StatusUnauthorized {
		t.Fatalf("real active successor accepted the restored old cookie: %d", status)
	}
	if status, _ := serveTestRequest(t, ctx, old, http.MethodGet, readPath, nil, false); status < 500 {
		t.Fatalf("retired replica continued serving reads: %d", status)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	a, b := serveTestClient(t, first, pem, jar), serveTestClient(t, second, pem, jar)
	action, csrf := serveTestLoginFlow(t, ctx, a)
	password, err := os.ReadFile("/tmp/password")
	if err != nil {
		t.Fatal(err)
	}
	defer clear(password)
	credentials := []byte(testJSON(t, map[string]string{"method": "password", "identifier": "local-admin", "password": string(password), "csrf_token": csrf}))
	defer clear(credentials)
	if status, _ := serveTestRequest(t, ctx, b, http.MethodPost, action, credentials, true); status != http.StatusOK {
		t.Fatalf("real active successor could not log in across replicas: %d", status)
	}
	if status, body := serveTestRequest(t, ctx, b, http.MethodGet, readPath, nil, false); status != http.StatusOK ||
		!bytes.Contains(body, []byte(`"revision":"3"`)) {
		t.Fatalf("restored authorized read did not obtain the last historical revision: %d", status)
	}
	if status, _ := serveTestRequest(t, ctx, b, http.MethodGet, "/v1/current-intent?tenantId=tenant-b&resourceId=policy", nil, false); status != http.StatusForbidden {
		t.Fatalf("recovery changed the authorization for a foreign tenant: %d", status)
	}
	content := `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[]}`
	candidate := base64.StdEncoding.EncodeToString([]byte(content))
	request := map[string]any{"tenantId": "tenant-a", "resourceId": "policy", "expectedRevision": "3", "candidate": candidate}
	status, reply := serveTestRequest(t, ctx, a, http.MethodPost, "/v1/intent:preview", []byte(testJSON(t, request)), true)
	var preview struct {
		Hash string `json:"planHash"`
	}
	if status != http.StatusOK || json.Unmarshal(reply, &preview) != nil || len(preview.Hash) != 64 {
		t.Fatalf("the restored control plane could not preview a new authorized release: %d", status)
	}
	delete(request, "candidate")
	request["intentJson"], request["planHash"], request["requestId"], request["idempotencyKey"] =
		candidate, preview.Hash, "after-recovery", "after-recovery"
	if status, reply := serveTestRequest(t, ctx, b, http.MethodPost, "/v1/intent:submit", []byte(testJSON(t, request)), true); status != http.StatusOK ||
		!bytes.Contains(reply, []byte(`"revision":"4"`)) {
		t.Fatalf("the restored control plane could not atomically publish the next revision: %d", status)
	}
	t.Log("two official recovered serve replicas accepted a new password login, rejected the old cookie and foreign tenant, read revision 3 and atomically published revision 4")
}

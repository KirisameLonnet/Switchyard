//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/auth/policy"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

const nativeTestDir = "/tmp/switchyard-node-fixture"

type nativeRecoveryFixture struct {
	oldIntent     []*os.Process
	authority     []*os.Process
	oldController *os.Process
	passwordRelay *serveTestRelay
	password      *retiredPasswordTest
}

func nativeServeMode(mode string) bool {
	return mode == "serve-node" || mode == "serve-large-node" || mode == "serve-large-node-crash" || successorServeMode(mode)
}

func successorServeMode(mode string) bool {
	return mode == "serve-recovery-reserve" || mode == "serve-recovery-grants-mismatch" ||
		mode == "serve-recovery-activate" || mode == "serve-recovery-quorum" || mode == "serve-recovery-password" || mode == "serve-large-recovery-activate"
}

func serveTestInterfaces(interfaces []net.Interface, mode string) bool {
	if mode == inventoryObservationServeMode || mode == roleBindingNativeMode {
		names := make([]string, 0, len(interfaces))
		for _, iface := range interfaces {
			names = append(names, iface.Name)
		}
		slices.Sort(names)
		if mode == roleBindingNativeMode {
			return slices.Equal(names, []string{"bind_in", "bind_other", "bind_out", "lo"})
		}
		return slices.Equal(names, []string{"inventory0", "lo"})
	}
	if !nativeServeMode(mode) && !routedNativeServeMode(mode) && mode != linuxStageReturnMode && mode != mixedNativeMode {
		return len(interfaces) == 1 && interfaces[0].Flags&net.FlagLoopback != 0
	}
	names := make([]string, 0, len(interfaces))
	for _, iface := range interfaces {
		names = append(names, iface.Name)
	}
	slices.Sort(names)
	if mode == mixedNativeMode {
		if finalTopologyFixture() {
			return slices.Equal(names, []string{"lo"})
		}
		if os.Getenv("SWITCHYARD_MIXED_NATIVE_FAULT") == "linux-confirmed" {
			return slices.Equal(names, []string{"chosen", "lan", "lan-peer", "lo"})
		}
		return slices.Equal(names, []string{"chosen", "lan", "lo", "peer_chosen"})
	}
	if routedMultiServeMode(mode) {
		return slices.Equal(names, []string{"chosen", "fallback", "lan", "lo", "work-control"})
	}
	if routedWriterServeMode(mode) || mode == linuxStageReturnMode && os.Getenv("SWITCHYARD_LINUX_STAGE") == "activate-upgrade" {
		return slices.Equal(names, []string{"chosen", "fallback", "lan", "lo"})
	}
	if mode == "serve-routed-prepare" || mode == linuxStageReturnMode {
		return slices.Equal(names, []string{"chosen", "lan", "lan-peer", "lo", "peer_chosen"})
	}
	return slices.Equal(names, []string{"lan", "lan-peer", "lo"})
}

func serveTestNodeACL(t *testing.T, ctx context.Context, store *clientv3.Client, label string, keys ...string) {
	t.Helper()
	add := func(name string) {
		t.Helper()
		if _, err := store.UserAddWithOptions(ctx, name, "", &clientv3.UserAddOptions{NoPassword: true}); err != nil {
			t.Fatal(err)
		}
	}
	role := "fixture-node"
	if _, err := store.RoleAdd(ctx, role); err != nil {
		t.Fatal(err)
	}
	for _, key := range keys {
		if _, err := store.RoleGrantPermission(ctx, role, key, "", clientv3.PermissionType(clientv3.PermRead)); err != nil {
			t.Fatal(err)
		}
	}
	for user, grant := range map[string]string{"root": "root", label + "-client": "root", label + "-node": role} {
		add(user)
		if _, err := store.UserGrantRole(ctx, user, grant); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AuthEnable(ctx); err != nil {
		t.Fatal(err)
	}
}

func serveTestPublishedNode(t *testing.T, ctx context.Context, dir string, config serveConfig, authority, intent *clientv3.Client,
	browser *http.Client, signingSeed []byte, recovery nativeRecoveryFixture, storage *serveTestReleaseStorage) {
	t.Helper()
	const tenant, resource = "tenant-a", "policy"
	s3Crash := os.Getenv("SWITCHYARD_SERVE_TEST_MODE") == "serve-large-node-crash"
	oldSnapshot := filepath.Join(dir, "old-node-intent.db")
	if len(recovery.oldIntent) != 0 {
		saveServeTestIntentSnapshot(t, ctx, config.ETCD, intent, oldSnapshot)
	}
	var native struct {
		NFTVersion, BaseDigest string
		Device, Inode          uint64
	}
	if err := readAuthorizeInput("/tmp/native-input.json", &native, 4096); err != nil || len(native.BaseDigest) != 64 ||
		native.Device == 0 || native.Inode == 0 || native.NFTVersion == "" {
		t.Fatal("invalid observation from disposable native node")
	}
	inputs := serveCompilationInputs(tenant, 1, native.NFTVersion, native.BaseDigest)
	if storage != nil {
		inputs = serveScaleBlockInputs(t, inputs, true)
	}
	registerServeCompilationInputs(t, ctx, dir, config, inputs)
	content := `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[{"id":"verified-block","order":10,"match":{},"action":{"kind":"block"}}]}`
	publish := func(expected uint64) *v1.GetCommitWorkResponse {
		t.Helper()
		candidate := base64.StdEncoding.EncodeToString([]byte(content))
		pre := map[string]any{"tenantId": tenant, "resourceId": resource, "candidate": candidate}
		if expected == 0 {
			pre["createIfAbsent"] = true
		} else {
			pre["expectedRevision"] = fmt.Sprint(expected)
		}
		code, data := serveTestRequest(t, ctx, browser, http.MethodPost, "/v1/intent:preview", []byte(testJSON(t, pre)), true)
		var preview v1.PreviewIntentResponse
		if code != http.StatusOK || protojson.Unmarshal(data, &preview) != nil || len(preview.PlanHash) != 64 {
			t.Fatalf("shipped preview did not compile the native observation: status %d", code)
		}
		delete(pre, "candidate")
		id := fmt.Sprintf("publish-native-%d", expected+1)
		pre["idempotencyKey"], pre["requestId"], pre["intentJson"], pre["planHash"] = id, id, candidate, preview.PlanHash
		submit := []byte(testJSON(t, pre))
		publisher := *browser
		resuming := s3Crash && expected == 2
		if resuming {
			// The shipped console allows twelve seconds per control API request.
			publisher.Timeout = 12 * time.Second
		}
		const submitPath = "/v1/intent:submit"
		started := time.Now()
		code, data, err := serveTestExchange(ctx, &publisher, http.MethodPost, submitPath, submit, true)
		if resuming && (code == http.StatusServiceUnavailable || errors.Is(err, context.DeadlineExceeded)) {
			t.Logf("first post-crash publication returned status %d and error %v after %s; retrying the exact request", code, err, time.Since(started))
			code, data, err = serveTestExchange(ctx, &publisher, http.MethodPost, submitPath, submit, true)
		}
		if err != nil {
			t.Fatalf("publication transport failed for revision %d: %v", expected+1, err)
		}
		var release v1.SubmitIntentResponse
		if code != http.StatusOK || protojson.Unmarshal(data, &release) != nil || release.Revision != expected+1 {
			t.Fatalf("shipped serve did not publish revision %d: status %d (%s)", expected+1, code, data)
		}
		if resuming {
			code, data = serveTestRequest(t, ctx, &publisher, http.MethodPost, submitPath, submit, true)
			var replay v1.SubmitIntentResponse
			if code != http.StatusOK || protojson.Unmarshal(data, &replay) != nil || !proto.Equal(&replay, &release) {
				t.Fatalf("post-crash retry changed the committed result: status %d (%s)", code, data)
			}
			t.Logf("post-crash revision %d and exact idempotent replay succeeded in %s", release.Revision, time.Since(started))
		}
		path := "/v1/commit-work?tenantId=" + tenant + "&resourceId=" + resource + "&workId=" + release.WorkId
		code, data = serveTestRequest(t, ctx, browser, http.MethodGet, path, nil, false)
		var work v1.GetCommitWorkResponse
		if code != http.StatusOK || protojson.Unmarshal(data, &work) != nil || work.PlanHash != preview.PlanHash ||
			len(work.ArtifactDigest) != 64 || work.Revision != release.Revision {
			t.Fatal("shipped Work did not verify the publication")
		}
		return &work
	}
	old := publish(0)
	current := publish(1)
	permitFor := func(work *v1.GetCommitWorkResponse) domain.InitialBlockPermit {
		return domain.InitialBlockPermit{TenantID: tenant, NodeID: "router", NamespaceID: "test-router", LeaseID: "fixture-lease",
			OperationID: "published-first", Epoch: config.Recovery.Epoch, ExpiresAt: time.Now().Add(2 * time.Minute).UTC().Format(time.RFC3339),
			PlanHash: work.PlanHash, ReleaseResourceID: resource, ReleaseWorkID: work.WorkId, TargetRevision: work.Revision, ArtifactDigest: work.ArtifactDigest}
	}
	oper := filepath.Join(dir, "publish-node-authority.json")
	input := filepath.Join(dir, "publish-node-permit.json")
	writeServeTestJSON(t, oper, blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery})
	issuance := oper
	if storage != nil {
		issuance = filepath.Join(dir, "node-object-authority.json")
		writeServeTestJSON(t, issuance, blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery, ReleaseObjects: storage.config})
	}
	issue := func(permit domain.InitialBlockPermit, valid bool) {
		t.Helper()
		writeServeTestJSON(t, input, permit)
		result, err := exec.CommandContext(ctx, "/tmp/switchyard", "authorize-block", "--config", issuance, "--permit", input).CombinedOutput()
		if (err == nil) != valid || !valid && !strings.Contains(string(result), "initial block publication") {
			t.Fatalf("operator issuance returned %v (%s), wanted valid=%v", err, result, valid)
		}
	}
	issue(permitFor(old), false)
	permit := permitFor(current)
	invalid := permit
	invalid.ArtifactDigest = strings.Repeat("b", 64)
	issue(invalid, false)
	invalid = permit
	invalid.LeaseID = "wrong-lease"
	issue(invalid, false)
	invalid = permit
	invalid.TenantID = "tenant-b"
	issue(invalid, false)
	issue(permit, true)
	issue(permit, true)

	encoded := base64.RawURLEncoding.EncodeToString
	root := config.ETCD.Root
	tenantKey := root + "/tenants/" + encoded([]byte(tenant))
	assignment := tenantKey + "/nodes/" + encoded([]byte(permit.NodeID)) + "/namespaces/" + encoded([]byte(permit.NamespaceID)) + "/initial-block"
	operation := tenantKey + "/block-operations/" + encoded([]byte(permit.OperationID))
	target := tenantKey + "/resources/" + encoded([]byte(resource)) + "/current"
	artifact := tenantKey + "/work/" + encoded([]byte(permit.ReleaseWorkID)) + "-release"
	recoveryPrefix := config.Recovery.HeadKey + "/node-recovery/" + encoded([]byte(permit.Epoch))
	challenge := func(id string) string {
		return recoveryPrefix + "/rounds/" + encoded([]byte(id)) + "/challenge/" +
			encoded([]byte(tenant)) + "/" + encoded([]byte(permit.NodeID)) + "/" + encoded([]byte(permit.NamespaceID))
	}
	serveTestNodeACL(t, ctx, authority, "recovery", config.Recovery.HeadKey,
		config.Recovery.HeadKey+"/epochs/"+encoded([]byte(permit.Epoch)), config.Recovery.HeadKey+"/checkpoints/"+encoded([]byte(permit.Epoch)),
		recoveryPrefix+"/current", challenge("native-recovery-1"), challenge("native-recovery-2"),
		config.Recovery.HeadKey+"/successors/"+encoded([]byte(permit.Epoch))+"/node-takeover/challenge/"+
			encoded([]byte(tenant))+"/"+encoded([]byte(permit.NodeID))+"/"+encoded([]byte(permit.NamespaceID)))
	readKeys := []string{root + "/authority/writer-head", assignment, operation, target, artifact}
	if storage != nil {
		artifactProof := assignment + "-artifact"
		readKeys = append(readKeys, artifactProof)
		proof, err := intent.Txn(ctx).Then(clientv3.OpGet(assignment), clientv3.OpGet(artifactProof)).Commit()
		if err != nil || len(proof.Responses) != 2 {
			t.Fatal("could not verify the scoped artifact transaction")
		}
		permitRows, projectionRows := proof.Responses[0].GetResponseRange().Kvs, proof.Responses[1].GetResponseRange().Kvs
		if len(permitRows) != 1 || len(projectionRows) != 1 || permitRows[0].ModRevision != projectionRows[0].ModRevision ||
			len(projectionRows[0].Value) >= 256<<10 || bytes.Contains(projectionRows[0].Value, []byte("198.18.1.1")) {
			t.Fatal("the node projection was not small, scoped and atomic with its permit")
		}
		program, err := compiler.VerifyScopedLinuxBlockArtifact(projectionRows[0].Value, tenant, permit.NodeID, permit.NamespaceID, permit.PlanHash)
		if err != nil || len(program.Drop) != 2 || program.LeaseID != permit.LeaseID {
			t.Fatal("the projected program did not reconstruct the authorized global hash")
		}
		if s3Crash {
			storage.stop()
			t.Log("the S3 process was killed after a single scoped artifact was committed with the node permit")
		} else {
			storage.pause(t)
			t.Log("the S3 process was paused after a single scoped artifact was committed with the node permit")
		}
		storage.requireUnavailable(t, ctx, !s3Crash)
	}
	serveTestNodeACL(t, ctx, intent, "intent", readKeys...)

	if err := os.Mkdir(nativeTestDir, 0700); err != nil {
		t.Fatal(err)
	}
	writeServeTestFile(t, nativeTestDir+"/recovery.seed", signingSeed)
	nodeClient := func(label string, source serveETCD) serveETCD {
		t.Helper()
		for _, suffix := range []string{"-node.pem", "-node-key.pem"} {
			data, err := os.ReadFile(filepath.Join(dir, label+suffix))
			if err != nil {
				t.Fatal(err)
			}
			writeServeTestFile(t, nativeTestDir+"/"+label+suffix, data)
		}
		source.CertFile = nativeTestDir + "/" + label + "-node.pem"
		source.KeyFile = nativeTestDir + "/" + label + "-node-key.pem"
		return source
	}
	nodeIntent := nodeClient("intent", config.ETCD)
	nodeRecovery := config.Recovery
	nodeRecovery.ETCD = nodeClient("recovery", nodeRecovery.ETCD)
	node := nodeActivationConfig{OperationID: permit.OperationID, JournalDir: "/tmp/native-journal",
		Authority: blockAuthorityConfig{Intent: nodeIntent, Recovery: nodeRecovery},
		nodePreparationConfig: nodePreparationConfig{NFTPath: "/tmp/native-toolkit/nft", PlanHash: permit.PlanHash,
			Lease: linuxnft.BlockLease{TenantID: tenant, NodeID: permit.NodeID, Namespace: permit.NamespaceID, Device: native.Device,
				Inode: native.Inode, LeaseID: permit.LeaseID, Table: "switchyard_test", Chain: "tenant_a", HookChain: "installed_forward"}}}
	writeServeTestJSON(t, nativeTestDir+"/node.json", node)
	node.Lease.TenantID = "tenant-b"
	writeServeTestJSON(t, nativeTestDir+"/foreign.json", node)
	// Copying the staging directory is enabled only after every ACL and
	// native activation input has been set up.
	writeServeTestFile(t, "/tmp/native-ready", []byte("ready\n"))
	t.Log("real serve issued a current exact release; older, foreign, wrong-lease and wrong-artifact reservations were refused")
	waitServeTest(t, ctx, nil, func() bool { _, err := os.Stat("/tmp/native-applied"); return err == nil })
	if storage != nil {
		if s3Crash {
			storage.start(t, ctx)
		} else {
			storage.resume(t)
		}
		t.Log("the shipped Linux agent installed the projected artifact while S3 was unavailable")
		for _, published := range []*v1.GetCommitWorkResponse{old, current} {
			path := "/v1/commit-work?tenantId=" + tenant + "&resourceId=" + resource + "&workId=" + published.WorkId
			code, _ := serveTestRequest(t, ctx, browser, http.MethodGet, path, nil, false)
			if code != http.StatusOK {
				t.Fatalf("real S3 recovery did not recover revision %d: %d", published.Revision, code)
			}
		}
	}
	latest := publish(2)
	if s3Crash {
		path := "/v1/commit-works?tenantId=" + tenant + "&resourceId=" + resource + "&pageSize=4"
		code, data := serveTestRequest(t, ctx, browser, http.MethodGet, path, nil, false)
		var list v1.ListCommitWorkResponse
		if code != http.StatusOK || protojson.Unmarshal(data, &list) != nil || len(list.Items) != 3 || list.NextBeforeRevision != 0 {
			t.Fatalf("post-crash history did not contain exactly three releases: status %d (%s)", code, data)
		}
		for i, work := range []*v1.GetCommitWorkResponse{latest, current, old} {
			entry := list.Items[i]
			if entry == nil || entry.WorkId != work.WorkId || entry.Revision != work.Revision || entry.ArtifactDigest != work.ArtifactDigest {
				t.Fatalf("post-crash history changed Work at revision %d", work.Revision)
			}
		}
		t.Log("the formal Work list contained exactly the three original revision identities after the retry")
		t.Log("after SIGKILL and restart, S3 served the exact historical objects and accepted a new formal release")
	}
	writeServeTestFile(t, "/tmp/native-obsolete", []byte("ready\n"))
	waitServeTest(t, ctx, nil, func() bool { _, err := os.Stat("/tmp/native-stale"); return err == nil })
	if os.Getenv("SWITCHYARD_SERVE_TEST_MODE") == "serve-recovery-password" {
		recovery.password = serveTestPrepareRetiredPassword(t, ctx, dir, config, browser, recovery.passwordRelay)
	}
	seal := func(command string) {
		t.Helper()
		if data, err := exec.CommandContext(ctx, "/tmp/switchyard", command, "--config", oper).CombinedOutput(); err != nil {
			t.Fatalf("cannot seal actual publication history with %s: %v (%s)", command, err, data)
		}
	}
	seal("maintenance")
	mismatch := os.Getenv("SWITCHYARD_SERVE_TEST_MODE") == "serve-recovery-grants-mismatch"
	if mismatch {
		key := root + "/tenants/" + encoded([]byte("tenant-control")) + "/auth/snapshots/inventory-read"
		disagrees := policy.Snapshot{Tenant: "tenant-control", Version: grantadmin.PolicyVersion, Complete: true, Grants: []policy.Grant{}}
		if _, err := intent.Put(ctx, key, testJSON(t, disagrees)); err != nil {
			t.Fatal(err)
		}
	}
	if storage == nil {
		seal("checkpoint-authority")
	} else {
		serveTestExternalCheckpoint(t, ctx, dir, oper, config, authority, intent, storage, latest)
	}
	serveTestSignedNodeRecovery(t, ctx, dir, config, authority, recoveryPrefix+"/current", permit, len(recovery.oldIntent) != 0)
	if len(recovery.oldIntent) != 0 {
		serveTestReserveRecoveredAuthority(t, ctx, dir, config, authority, intent, recovery, oldSnapshot, mismatch, browser, storage, latest)
	}
}

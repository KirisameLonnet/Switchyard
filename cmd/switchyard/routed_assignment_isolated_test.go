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
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/agent"
	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

func serveTestRoutedAssignment(t *testing.T, ctx context.Context, dir string, config serveConfig, intent, authority *clientv3.Client,
	first, second *http.Client, inputs domain.CompilationInputs, policy []byte, initial *v1.GetCommitWorkResponse, mode string,
) {
	t.Helper()
	const tenant = "tenant-a"
	node, namespace := "router", "test-router"
	leases := domain.RoutedPlanLeases{Prerouting: "classified", Forwarding: "guarded", Egresses: []string{"routed-v4", "routed-v6"}}
	if wireGuardServeMode(mode) {
		node, namespace = "wg-node", "wg-data"
		leases = domain.RoutedPlanLeases{Prerouting: "classifier", Forwarding: "forwarding", Egresses: []string{"wg-egress"}}
	}
	const initialOperation, shortOperation, renewal, nextOperation, alteredOperation = "initial-routed", "short-routed", "renew-routed", "next-routed", "altered-routed"
	const rollbackOperation = "rollback-routed"
	encode := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	scope := config.ETCD.Root + "/tenants/" + encode(tenant)
	current := scope + "/resources/" + encode(inputs.ResourceID) + "/current"
	assignmentKey := scope + "/nodes/" + encode(node) + "/namespaces/" + encode(namespace) + "/routed-current"
	operationKey := func(id string) string { return scope + "/routed-operations/" + encode(id) }
	rawInputs := current + "-compilation-inputs"
	inputFence := rawInputs + "-generation"
	readKeys := []string{config.ETCD.Root + "/authority/writer-head", current, assignmentKey, inputFence,
		operationKey(initialOperation), operationKey(shortOperation), operationKey(renewal), operationKey(nextOperation), operationKey(alteredOperation),
		operationKey(rollbackOperation)}
	if mode == wireGuardChoiceServeMode {
		for _, stage := range wireGuardChoiceStages {
			readKeys = append(readKeys, operationKey(stage.operation))
		}
	}
	serveTestNodeACL(t, ctx, intent, "intent", readKeys...)
	serveTestNodeACL(t, ctx, authority, "recovery", config.Recovery.HeadKey,
		config.Recovery.HeadKey+"/epochs/"+encode(config.Recovery.Epoch))

	writer := blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery}
	operator := filepath.Join(dir, "assign-routed-operator.json")
	permitFile := filepath.Join(dir, "routed-permit.json")
	writeServeTestJSON(t, operator, writer)
	issue := func(permit domain.RoutedPlanPermit, accept bool) {
		t.Helper()
		writeServeTestJSON(t, permitFile, permit)
		output, err := exec.CommandContext(ctx, "/tmp/switchyard", "authorize-routed", "--config", operator, "--permit", permitFile).CombinedOutput()
		if (err == nil) != accept || !accept && !bytes.Contains(output, []byte(etcd.ErrRoutedPermit.Error())) {
			t.Fatalf("official routed permit returned %v (%s), want success %t", err, output, accept)
		}
	}
	readConfig := nodeRoutedPlanConfig{Authority: writer}
	readConfig.Authority.Intent.CertFile = filepath.Join(dir, "intent-node.pem")
	readConfig.Authority.Intent.KeyFile = filepath.Join(dir, "intent-node-key.pem")
	readConfig.Authority.Recovery.ETCD.CertFile = filepath.Join(dir, "recovery-node.pem")
	readConfig.Authority.Recovery.ETCD.KeyFile = filepath.Join(dir, "recovery-node-key.pem")
	readFile := filepath.Join(dir, "routed-node.json")
	wantRoutes := 2
	if mode == "serve-routed-transport" {
		wantRoutes = 4
	}
	requestFor := func(p domain.RoutedPlanPermit) etcd.RoutedPlanRequest {
		return etcd.RoutedPlanRequest{TenantID: p.TenantID, NodeID: p.NodeID, NamespaceID: p.NamespaceID, OperationID: p.OperationID,
			NodeFence: p.NodeFence, ExpectedCurrentRevision: p.ExpectedCurrentRevision, Leases: p.Leases}
	}
	read := func(request etcd.RoutedPlanRequest, accept bool) etcd.RoutedAssignment {
		t.Helper()
		readConfig.Request = request
		writeServeTestJSON(t, readFile, readConfig)
		output, err := exec.CommandContext(ctx, "/tmp/switchyard", "node-routed-plan", "--config", readFile).CombinedOutput()
		if (err == nil) != accept || !accept && !bytes.Contains(output, []byte(etcd.ErrRoutedPermit.Error())) {
			t.Fatalf("the node plan reader did not enforce exact authorization: %v (%s)", err, output)
		}
		var result etcd.RoutedAssignment
		if accept && (json.Unmarshal(output, &result) != nil || result.Permit.OperationID != request.OperationID ||
			result.Artifact.Plan.Program.NodeID != request.NodeID || result.Artifact.Plan.Program.NamespaceID != request.NamespaceID ||
			len(result.Artifact.Plan.Program.Routes) != wantRoutes) {
			t.Fatal("the reader did not return the selected native program with both exact route families")
		}
		return result
	}
	p := domain.RoutedPlanPermit{TenantID: tenant, NodeID: node, NamespaceID: namespace, OperationID: initialOperation,
		AuthorityEpoch: config.Recovery.Epoch, AuthorityGeneration: 1, NodeFence: 1,
		ReleaseResourceID: inputs.ResourceID, ReleaseWorkID: initial.WorkId, TargetRevision: initial.Revision,
		InputGeneration: inputs.Generation, PlanHash: initial.PlanHash, ArtifactDigest: initial.ArtifactDigest,
		ExpiresAt: time.Now().Add(time.Minute).UTC().Format(time.RFC3339),
		Leases:    leases}
	bad := p
	bad.Leases.Forwarding = "other-chain"
	issue(bad, false)
	bad = p
	bad.AuthorityGeneration++
	issue(bad, false)
	bad = p
	bad.ExpiresAt = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	issue(bad, false)
	// The exact replay reconstructs the small generation fence for an
	// otherwise immutable registration written by a previous product build.
	if _, err := intent.Delete(ctx, inputFence); err != nil {
		t.Fatal(err)
	}
	issue(p, false)
	registerServeCompilationInputs(t, ctx, dir, config, inputs)
	issue(p, true)
	issue(p, true)
	initialRead := read(requestFor(p), true)
	if initialRead.Permit.PlanHash != initial.PlanHash || initialRead.Permit.ArtifactDigest != initial.ArtifactDigest ||
		len(initialRead.Artifact.Steps) != 4 {
		t.Fatal("the official node read did not carry the independently pinned plan identity")
	}
	if wireGuardLiveMode(mode) {
		verifyWireGuardGuestInstallation(t, ctx, dir, operator, config, intent, first, second, initialRead, requestFor(p), inputs, policy, mode, issue)
		return
	}
	if routedNativeServeMode(mode) {
		native := stageServeTestRoutedNode(t, readConfig, initialRead, mode)
		if mode == "serve-routed-import" {
			waitRoutedPreflight(t, ctx, "ip-source-installed")
			proof := readServeTestRoutedReceipt(t, "/tmp/routed-import-receipt.json", 1)
			checkRecordedRoutedReceipt(t, ctx, dir, operator, proof, true)
			checkRoutedReceiptWatermark(t, ctx, config, intent, proof, true)
			t.Log("the frozen IP group produced a signed native confirmation for the real dual-stack installation")
			return
		}
		if mode == "serve-routed-choice" {
			serveTestRoutedChoice(t, ctx, dir, operator, config, first, second, inputs, policy, native, p, nextOperation, rollbackOperation, issue)
			return
		}
		if mode == "serve-routed-source-upgrade" {
			serveTestRoutedIntervalUpgrade(t, ctx, dir, operator, config, first, second, inputs, policy, native, p, nextOperation, issue)
			return
		}
		if routedClassServeMode(mode) {
			waitRoutedPreflight(t, ctx, "transport-done")
			return
		}
		if mode == "serve-routed-upgrade" {
			serveTestRoutedUpgrade(t, ctx, dir, operator, config, intent, first, second, inputs, policy, native, p, nextOperation, rollbackOperation, issue)
			return
		}
		if mode == "serve-routed-apply" {
			waitRoutedPreflight(t, ctx, "guard-killed")
			newPermit := p
			newPermit.OperationID, newPermit.NodeFence = renewal, 2
			newPermit.ExpiresAt = time.Now().Add(time.Minute).UTC().Format(time.RFC3339)
			issue(newPermit, true)
			native.Request = requestFor(newPermit)
			writeServeTestJSON(t, "/tmp/switchyard-routed-fixture/renewal.json", native)
			writeServeTestFile(t, "/tmp/routed-preflight-renewed", []byte("ready\n"))
			waitRoutedPreflight(t, ctx, "done")

			assignment, err := intent.Get(ctx, assignmentKey)
			if err != nil || len(assignment.Kvs) != 1 {
				t.Fatal("could not load the actual assignment for a defensive path rejection")
			}
			var forged struct {
				etcd.RoutedAssignment
				ReleaseRevision int64  `json:"releaseModRevision"`
				InputFence      string `json:"inputFence"`
			}
			if json.Unmarshal(assignment.Kvs[0].Value, &forged) != nil {
				t.Fatal("could not decode the actual assignment for a defensive path rejection")
			}
			forged.Permit.OperationID, forged.Permit.NodeFence = alteredOperation, 3
			forged.Artifact.Plan.Program.Prerouting.Table = "../invalid/path"
			value := testJSON(t, forged)
			if _, err := intent.Txn(ctx).Then(clientv3.OpPut(assignmentKey, value), clientv3.OpPut(operationKey(alteredOperation), value)).Commit(); err != nil {
				t.Fatal(err)
			}
			native.Request = requestFor(forged.Permit)
			writeServeTestJSON(t, "/tmp/switchyard-routed-fixture/forged.json", native)
			writeServeTestFile(t, "/tmp/routed-preflight-forged", []byte("ready\n"))
			waitRoutedPreflight(t, ctx, "forged-denied")
			return
		}
		waitRoutedPreflight(t, ctx, "done")
		inputs.Generation++
		registerServeCompilationInputs(t, ctx, dir, config, inputs)
		writeServeTestFile(t, "/tmp/routed-preflight-stale", []byte("ready\n"))
		waitRoutedPreflight(t, ctx, "denied")
		return
	}
	for _, alter := range []func(*etcd.RoutedPlanRequest){
		func(req *etcd.RoutedPlanRequest) { req.TenantID = "tenant-b" },
		func(req *etcd.RoutedPlanRequest) { req.NamespaceID = "another-namespace" },
		func(req *etcd.RoutedPlanRequest) { req.NodeID = "other-node" },
		func(req *etcd.RoutedPlanRequest) { req.Leases.Prerouting = "other-classifier" },
		func(req *etcd.RoutedPlanRequest) { req.NodeFence++ },
	} {
		invalid := requestFor(p)
		alter(&invalid)
		read(invalid, false)
	}
	_, scopedClient, closeReader, err := openActiveNodeAuthority(ctx, readConfig.Authority)
	if err != nil {
		t.Fatal(err)
	}
	defer closeReader()
	for _, key := range []string{rawInputs, scope + "/work/" + encode(initial.WorkId) + "-release",
		config.ETCD.Root + "/tenants/" + encode("tenant-b") + "/auth/fence"} {
		if _, err := scopedClient.Get(ctx, key); err == nil {
			t.Fatal("the node certificate could read wider source or tenant data")
		}
	}
	if _, err := scopedClient.Put(ctx, assignmentKey, "forbidden"); err == nil {
		t.Fatal("the read-only node certificate could write its own assignment")
	}

	short := p
	short.OperationID, short.NodeFence = shortOperation, 2
	expires := time.Now().Add(4 * time.Second).UTC().Truncate(time.Second)
	short.ExpiresAt = expires.Format(time.RFC3339)
	issue(short, true)
	read(requestFor(short), true)
	read(requestFor(p), false)
	waitServeTestWithin(t, ctx, nil, 6*time.Second, "the actual routed permit expiry", func() bool { return !time.Now().Before(expires) })
	read(requestFor(short), false)
	issue(short, false)
	renew := p
	renew.OperationID, renew.NodeFence = renewal, 3
	issue(renew, true)
	read(requestFor(renew), true)
	inputs.Generation++
	registerServeCompilationInputs(t, ctx, dir, config, inputs)
	read(requestFor(renew), false)
	issue(renew, false)

	expected := "1"
	request := map[string]any{"tenantId": tenant, "resourceId": inputs.ResourceID, "expectedRevision": expected, "candidate": policy}
	code, reply := serveTestRequest(t, ctx, first, http.MethodPost, "/v1/intent:preview", []byte(testJSON(t, request)), true)
	var preview v1.PreviewIntentResponse
	if code != http.StatusOK || protojson.Unmarshal(reply, &preview) != nil || len(preview.PlanHash) != 64 {
		t.Fatalf("could not preview the next routed target: %d", code)
	}
	delete(request, "candidate")
	request["intentJson"], request["planHash"], request["requestId"], request["idempotencyKey"] = policy, preview.PlanHash, "routed-rev2", "routed-rev2"
	code, reply = serveTestRequest(t, ctx, second, http.MethodPost, "/v1/intent:submit", []byte(testJSON(t, request)), true)
	var release v1.SubmitIntentResponse
	if code != http.StatusOK || protojson.Unmarshal(reply, &release) != nil || release.Revision != 2 {
		t.Fatalf("could not publish the next actual target: %d", code)
	}
	workPath := "/v1/commit-work?tenantId=" + tenant + "&resourceId=" + inputs.ResourceID + "&workId=" + release.WorkId
	code, reply = serveTestRequest(t, ctx, first, http.MethodGet, workPath, nil, false)
	var work v1.GetCommitWorkResponse
	if code != http.StatusOK || protojson.Unmarshal(reply, &work) != nil {
		t.Fatalf("could not load the next exact native Work: %d", code)
	}
	next := renew
	next.OperationID, next.NodeFence = nextOperation, 4
	next.ReleaseWorkID, next.TargetRevision, next.ExpectedCurrentRevision = work.WorkId, work.Revision, 1
	next.PlanHash, next.ArtifactDigest, next.InputGeneration = work.PlanHash, work.ArtifactDigest, inputs.Generation
	bad = next
	bad.ExpectedCurrentRevision = 0
	issue(bad, false)
	issue(next, true)
	older := requestFor(next)
	older.ExpectedCurrentRevision = 0
	read(older, false)
	read(requestFor(next), true)
	read(requestFor(renew), false)
	t.Log("the actual read-only node was limited to its projected route plan, required its fence and previous revision, and rejected an expired or superseded permit and an obsolete observation generation")

	record, err := intent.Get(ctx, assignmentKey)
	var altered struct {
		etcd.RoutedAssignment
		ReleaseRevision int64  `json:"releaseModRevision"`
		InputFence      string `json:"inputFence"`
	}
	if err != nil || len(record.Kvs) != 1 || json.Unmarshal(record.Kvs[0].Value, &altered) != nil {
		t.Fatal("could not read the actual scoped assignment for corruption injection")
	}
	altered.Permit.OperationID, altered.Permit.NodeFence = alteredOperation, 5
	altered.Artifact.Plan.Program.Prerouting.Table = "wrong_native_table"
	corrupted := testJSON(t, altered)
	if _, err := intent.Txn(ctx).Then(clientv3.OpPut(assignmentKey, corrupted), clientv3.OpPut(operationKey(alteredOperation), corrupted)).Commit(); err != nil {
		t.Fatal(err)
	}
	read(requestFor(altered.Permit), false)
	t.Log("the shipped node's PlanHash and native renderer refused altered structured data even with matching etcd records")
}

func stageServeTestRoutedNode(t *testing.T, readConfig nodeRoutedPlanConfig, assignment etcd.RoutedAssignment, mode string) nodeRoutedPreparationConfig {
	t.Helper()
	const dir = "/tmp/switchyard-routed-fixture"
	config := writeServeRoutedNodeConfig(t, readConfig, assignment, dir, "/tmp/routed-native-scope.json", routedWriterServeMode(mode))
	foreign := config
	foreign.Request.NamespaceID = "different-namespace"
	writeServeTestJSON(t, filepath.Join(dir, "wrong-scope.json"), foreign)
	foreign = config
	foreign.Leases.Prerouting.Inode++
	foreign.Leases.Forwarding.Inode++
	writeServeTestJSON(t, filepath.Join(dir, "wrong-inode.json"), foreign)
	writeServeTestFile(t, "/tmp/routed-preflight-ready", []byte("ready\n"))
	return config
}

func writeServeRoutedNodeConfig(t *testing.T, readConfig nodeRoutedPlanConfig, assignment etcd.RoutedAssignment,
	dir, scopePath string, pauseAtReadback bool,
) nodeRoutedPreparationConfig {
	t.Helper()
	var scope struct{ Device, Inode uint64 }
	raw, err := os.ReadFile(scopePath)
	if err != nil || json.Unmarshal(raw, &scope) != nil || scope.Device == 0 || scope.Inode == 0 {
		t.Fatal("missing isolated Linux network namespace identity")
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	copyScopedTLS := func(config *serveETCD) {
		t.Helper()
		for _, path := range []*string{&config.CertFile, &config.KeyFile} {
			data, err := os.ReadFile(*path)
			if err != nil {
				t.Fatal(err)
			}
			*path = filepath.Join(dir, filepath.Base(*path))
			writeServeTestFile(t, *path, data)
		}
	}
	copyScopedTLS(&readConfig.Authority.Intent)
	copyScopedTLS(&readConfig.Authority.Recovery.ETCD)
	program := assignment.Artifact.Plan.Program
	lease := func(chain domain.LinuxRouteChain, hook string, priority int) linuxnft.BlockLease {
		return linuxnft.BlockLease{TenantID: assignment.Permit.TenantID, NodeID: program.NodeID, Namespace: program.NamespaceID,
			Device: scope.Device, Inode: scope.Inode, LeaseID: chain.LeaseID, Table: chain.Table, Chain: chain.Chain,
			HookChain: hook, Priority: priority}
	}
	config := nodeRoutedPreparationConfig{nodeRoutedPlanConfig: readConfig, RoutedExecutor: agent.RoutedExecutor{
		NFTPath: "/tmp/native-toolkit/nft", ReturnTable: 254, JournalDirectory: "/tmp/native-routed-journal",
		Leases: linuxnft.RoutedLease{Prerouting: lease(program.Prerouting, "pre", -150), Forwarding: lease(program.Forwarding, "forward_guard", 0)},
	}}
	if pauseAtReadback {
		config.NFTPath = "/tmp/routed-nft-readback"
	}
	writeServeTestJSON(t, filepath.Join(dir, "node.json"), config)
	return config
}

func waitRoutedPreflight(t *testing.T, ctx context.Context, stage string) {
	t.Helper()
	waitServeTestWithin(t, ctx, nil, 25*time.Second, "the disposable native preflight to finish "+stage, func() bool {
		_, err := os.Stat("/tmp/routed-preflight-" + stage)
		return err == nil
	})
}

//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

type routedSchedulingReplicas struct {
	processes [2]serveTestReplica
	configs   [2]serveConfig
	addresses [2]string
	intent    *os.Process
}

func serveTestRoutedSchedule(t *testing.T, ctx context.Context, dir string, config serveConfig, intent, authority *clientv3.Client,
	browser, peerBrowser *http.Client, work *v1.GetCommitWorkResponse, plans []compiler.LinuxHostNativePlan, serverPEM []byte, machines serveTestMachineCertificates,
	replicas routedSchedulingReplicas, inputs domain.CompilationInputs, policy []byte, mode string,
) {
	t.Helper()
	if len(plans) != 2 || len(plans[0].PrerequisiteScopes) != 1 || len(plans[1].PrerequisiteScopes) != 0 {
		t.Fatal("automatic coordination fixture did not publish a serial work graph")
	}
	encode := func(value string) string { return base64.RawURLEncoding.EncodeToString([]byte(value)) }
	tenant := config.ETCD.Root + "/tenants/" + encode(work.TenantId)
	current := tenant + "/resources/" + encode(work.ResourceId) + "/current"
	var nodeKeys [2]string
	var readers [2]blockAuthorityConfig
	for index, plan := range plans {
		nodeKeys[index] = tenant + "/nodes/" + encode(plan.Program.NodeID) + "/namespaces/" + encode(plan.Program.NamespaceID)
	}
	common := []string{config.ETCD.Root + "/authority/writer-head", current, current + "-compilation-inputs-generation"}
	serveTestNodeACL(t, ctx, intent, "intent", append(append([]string{}, common...), nodeKeys[0]+"/routed-current", nodeKeys[1]+"/routed-ready")...)
	addServeTestRoutedNodeReader(t, ctx, intent, "intent", append(append([]string{}, common...), nodeKeys[1]+"/routed-current")...)
	for i, name := range []string{"fixture-node", "fixture-node-second"} {
		prefix := nodeKeys[i] + "/routed-operations/"
		if _, err := intent.RoleGrantPermission(ctx, name, prefix, clientv3.GetPrefixRangeEnd(prefix), clientv3.PermissionType(clientv3.PermRead)); err != nil {
			t.Fatal(err)
		}
	}
	if routedDependencyHoldServeMode(mode) {
		if _, err := intent.RoleGrantPermission(ctx, "fixture-node", nodeKeys[1]+"/routed-conflict", "", clientv3.PermissionType(clientv3.PermRead)); err != nil {
			t.Fatal(err)
		}
	}
	rootKeys := []string{config.Recovery.HeadKey, config.Recovery.HeadKey + "/epochs/" + encode(config.Recovery.Epoch)}
	serveTestNodeACL(t, ctx, authority, "recovery", rootKeys...)
	addServeTestRoutedNodeReader(t, ctx, authority, "recovery", rootKeys...)
	certs := []tls.Certificate{machines.authorized, machines.unassigned}
	for i, plan := range plans {
		name, nodeDir, scopePath, seed := "node", "/tmp/switchyard-auto-first", "/tmp/routed-native-scope.json", "/tmp/routed-signing.seed"
		if i == 1 {
			name, nodeDir, scopePath, seed = "node-second", "/tmp/switchyard-auto-second", "/tmp/routed-second-scope.json", "/tmp/routed-foreign.seed"
		}
		reader := nodeRoutedPlanConfig{Authority: blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery}}
		reader.Authority.Intent.CertFile = filepath.Join(dir, "intent-"+name+".pem")
		reader.Authority.Intent.KeyFile = filepath.Join(dir, "intent-"+name+"-key.pem")
		reader.Authority.Recovery.ETCD.CertFile = filepath.Join(dir, "recovery-"+name+".pem")
		reader.Authority.Recovery.ETCD.KeyFile = filepath.Join(dir, "recovery-"+name+"-key.pem")
		assertRoutedStoreACL(t, ctx, reader.Authority, nodeKeys[1-i]+"/routed-operations/")
		readers[i] = reader.Authority
		if i == 1 {
			reader.Authority.Intent.Endpoints = []string{secondRouterEndpoint(config.ETCD.Endpoints[0])}
			reader.Authority.Recovery.ETCD.Endpoints = []string{secondRouterEndpoint(config.Recovery.ETCD.Endpoints[0])}
		}
		p := domain.RoutedPlanPermit{TenantID: work.TenantId, NodeID: plan.Program.NodeID, NamespaceID: plan.Program.NamespaceID,
			Leases: domain.RoutedPlanLeases{Prerouting: "classified", Forwarding: "guarded", Egresses: []string{"routed-v4", "routed-v6"}}}
		hold := routedDependencyHoldServeMode(mode) && i == 0
		native := writeServeRoutedNodeConfig(t, reader, etcd.RoutedAssignment{Permit: p, Artifact: compiler.LinuxHostNodeArtifact{Plan: plan}},
			nodeDir, scopePath, hold)
		watch := writeServeRoutedWatchConfig(t, nodeDir, seed, replicas.configs[i].GRPC.Work, certs[i], serverPEM, native, p)
		if hold {
			watch.DependencyConflictHold = true
			writeServeTestJSON(t, nodeDir+"/watch.json", watch)
		}
	}

	readOperations := func(i int) *clientv3.GetResponse {
		t.Helper()
		out, err := intent.Get(ctx, nodeKeys[i]+"/routed-operations/", clientv3.WithPrefix())
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	var downstream *clientv3.GetResponse
	waitServeTestWithin(t, ctx, nil, 12*time.Second, "automatic downstream assignment from official serve", func() bool {
		downstream = readOperations(1)
		return len(downstream.Kvs) != 0
	})
	if len(downstream.Kvs) != 1 || len(readOperations(0).Kvs) != 0 {
		t.Fatal("upstream was issued too soon or replica race created duplicate downstream operations")
	}
	var downstreamAssignment etcd.RoutedAssignment
	if json.Unmarshal(downstream.Kvs[0].Value, &downstreamAssignment) != nil || !downstreamAssignment.Permit.ScopedOperation ||
		downstreamAssignment.Permit.NodeFence != 1 || downstreamAssignment.Permit.ReleaseWorkID != work.WorkId {
		t.Fatal("downstream was not assigned the exact verified release at the first scoped fence")
	}
	for _, replica := range replicas.processes {
		if err := replica.Process.Kill(); err != nil {
			t.Fatal(err)
		}
	}
	for _, replica := range replicas.processes {
		select {
		case <-replica.done:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	for i := range replicas.configs {
		startServeTestReplica(t, ctx, dir, replicas.configs[i], replicas.addresses[i])
	}
	if len(readOperations(0).Kvs) != 0 || len(readOperations(1).Kvs) != 1 {
		t.Fatal("official restart lost or duplicated the still pending downstream operation")
	}
	writeServeTestFile(t, "/tmp/routed-auto-configured", []byte("ready\n"))
	if mode == "serve-routed-late-receipt" {
		serveTestRoutedLateReceipt(t, ctx, dir, config, intent, browser, peerBrowser, inputs, policy,
			nodeKeys, readers[1], downstreamAssignment.Permit)
		return
	}
	waitRoutedPreflight(t, ctx, "auto-forwarded")
	upstream := readOperations(0)
	redown := readOperations(1)
	ready, err := intent.Txn(ctx).Then(clientv3.OpGet(nodeKeys[0]+"/routed-ready"), clientv3.OpGet(nodeKeys[1]+"/routed-ready")).Commit()
	if err != nil || len(upstream.Kvs) != 1 || len(redown.Kvs) != 1 || redown.Kvs[0].ModRevision != downstream.Kvs[0].ModRevision {
		t.Fatal("actual restart or competing coordinators did not retain exactly one operation per scope")
	}
	upGate, downGate := ready.Responses[0].GetResponseRange().Kvs, ready.Responses[1].GetResponseRange().Kvs
	if len(upGate) != 1 || len(downGate) != 1 || !(downstream.Kvs[0].CreateRevision < downGate[0].CreateRevision &&
		downGate[0].CreateRevision < upstream.Kvs[0].CreateRevision && upstream.Kvs[0].CreateRevision < upGate[0].CreateRevision) {
		t.Fatal("actual revisions did not sequence the downstream signed receipt before upstream issuance and receipt")
	}
	query := "/v1/commit-work?tenantId=" + work.TenantId + "&resourceId=" + work.ResourceId + "&workId=" + work.WorkId
	code, raw := serveTestRequest(t, ctx, browser, http.MethodGet, query, nil, false)
	var completed v1.GetCommitWorkResponse
	if code != http.StatusOK || protojson.Unmarshal(raw, &completed) != nil ||
		completed.GetRoutedInstallation().GetPhase() != v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED ||
		len(completed.GetRoutedInstallation().GetNodes()) != 2 {
		t.Fatalf("published work did not complete through the automatic path: %d %s", code, raw)
	}
	t.Log("two automatic serve coordinators were killed and restarted with a pending serial release; etcd revisions prove one downstream assignment and receipt followed by one upstream assignment and receipt")
	if mode == "serve-routed-drift" {
		serveTestAutomaticRoutedDrift(t, ctx, dir, config, intent, browser, peerBrowser, inputs, policy, nodeKeys, replicas.intent)
		return
	}
	if mode == "serve-routed-conflict" {
		serveTestRoutedConflict(t, ctx, dir, config, intent, browser, peerBrowser, work, serverPEM, machines, replicas, nodeKeys, readers[0])
		return
	}
	if routedDependencyHoldServeMode(mode) {
		var afterHold func()
		if mode != "serve-routed-hold" {
			afterHold = func() {
				serveTestRoutedHeldUpgrade(t, ctx, dir, config, intent, browser, peerBrowser,
					inputs, policy, nodeKeys, readers, mode == "serve-routed-held-restore-upgrade")
			}
		}
		serveTestRoutedDependencyHold(t, ctx, intent, browser, work, nodeKeys, replicas.intent, afterHold)
		return
	}
	serveTestAutomaticRoutedVersions(t, ctx, dir, config, intent, browser, peerBrowser, inputs, policy, nodeKeys, readers)
}

func assertRoutedStoreACL(t *testing.T, ctx context.Context, config blockAuthorityConfig, foreign string) {
	t.Helper()
	_, client, close, err := openActiveNodeAuthority(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer close()
	if _, err := client.Get(ctx, foreign, clientv3.WithPrefix()); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("node read across the scoped immutable operation prefix: %v", err)
	}
}

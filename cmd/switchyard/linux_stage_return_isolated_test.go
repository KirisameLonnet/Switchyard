//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/agent"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

const linuxStageReturnMode = "serve-linux-stage-return"
const linuxStageFixture = "/tmp/linux-stage-fixture"

func withNativeLinuxReturnSnapshots(t *testing.T, snapshots []domain.Snapshot) {
	t.Helper()
	for i := range snapshots {
		snapshot := &snapshots[i]
		switch snapshot.Kind {
		case domain.SnapshotInventory, domain.SnapshotCapabilities:
			version, file := compiler.MixedRouteInventorySchemaV2, "/tmp/linux-return-inventory.json"
			if snapshot.Kind == domain.SnapshotCapabilities {
				version, file = compiler.MixedRouteCapabilitiesSchemaV2, "/tmp/linux-return-capabilities.json"
			}
			var outer struct {
				OPNsense json.RawMessage `json:"opnsense"`
			}
			var linux json.RawMessage
			if json.Unmarshal(snapshot.Content, &outer) != nil || readAuthorizeInput(file, &linux, 120<<10) != nil {
				t.Fatal("native Linux and independent PF fixture inputs are required")
			}
			snapshot.Content = []byte(testJSON(t, map[string]any{"schemaVersion": version, "linux": linux, "opnsense": outer.OPNsense}))
		case domain.SnapshotIntent:
			var policy map[string]json.RawMessage
			var rules []json.RawMessage
			if json.Unmarshal(snapshot.Content, &policy) != nil || json.Unmarshal(policy["rules"], &rules) != nil || len(rules) != 2 {
				t.Fatal("independent PF fixture policy is invalid")
			}
			rules[0] = json.RawMessage(`{"id":"linux-native-return","order":10,
				"match":{"sources":["192.0.2.2/32","2001:db8:1::2/128"],"destinations":["203.0.113.80","2001:db8:80::1"],
				"protocols":[17],"destinationPorts":[{"first":8443,"last":8443}]},"action":{"kind":"route","egress":"chosen-exit"}}`)
			policy["rules"] = json.RawMessage(testJSON(t, rules))
			snapshot.Content = []byte(testJSON(t, policy))
		}
	}
}

func verifyLinuxStageReturn(t *testing.T, ctx context.Context, dir string, config serveConfig, intent, authority *clientv3.Client,
	first, second *http.Client, signers mixedReleaseSigners, release domain.RouteStageRelease,
	query string, artifact, serverPEM []byte, machines serveTestMachineCertificates, replicas routedSchedulingReplicas,
	inputs domain.CompilationInputs, candidate []byte,
) {
	t.Helper()
	scope := mixedLinuxScope
	encoded := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	serveTestNodeACL(t, ctx, authority, "recovery", config.Recovery.HeadKey, config.Recovery.HeadKey+"/epochs/"+encoded(config.Recovery.Epoch))
	serveTestNodeACL(t, ctx, intent, "intent", config.ETCD.Root+"/authority/writer-head")
	operator, input := filepath.Join(dir, "linux-stage-authority.json"), filepath.Join(dir, "linux-stage-input.json")
	writeServeTestJSON(t, operator, blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery})
	run := func(command string, request, result any) {
		t.Helper()
		writeServeTestJSON(t, input, request)
		raw, err := exec.CommandContext(ctx, "/tmp/switchyard", command, "--config", operator, "--input", input).CombinedOutput()
		if err != nil || json.Unmarshal(raw, result) != nil {
			t.Fatalf("formal %s returned %v (%s)", command, err, raw)
		}
	}
	var assignment domain.RouteStageAssignment
	run("assign-route-stages", routeStageAssignRequest{scope, string(compiler.RoutePlatformLinux), release}, &assignment)
	local := compiler.StagedRouteScope{RouteScope: compiler.RouteScope{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID},
		Platform: compiler.RoutePlatformLinux}
	projected, err := compiler.ProjectStagedRouteNodeArtifact(artifact, scope.TenantID, local, release.PlanHash)
	if err != nil {
		t.Fatal(err)
	}
	program, _, err := compiler.VerifyStagedRouteNodeArtifact(projected, scope.TenantID, local, domain.PrepareReturn, release.PlanHash)
	if err != nil || program.Linux == nil || program.Linux.Return == nil || len(program.Linux.Program.Routes) != 2 {
		t.Fatalf("the formal artifact did not bind the two Linux reply paths: %v", err)
	}
	stageLinuxReturnCredentials(t, dir, config, *program.Linux, serverPEM, machines, signers)
	if linuxStageActivationFixture() {
		verifyLinuxStageActivation(t, ctx, dir, intent, config.ETCD.Root, assignment, signers.linux, query, first, second, replicas, run)
		if os.Getenv("SWITCHYARD_LINUX_STAGE") == "activate-upgrade" {
			verifyLinuxStageRevisions(t, ctx, dir, config, intent, first, second, inputs, candidate, release, replicas, signers.linux, run)
		}
		return
	}
	if mode := os.Getenv("SWITCHYARD_LINUX_STAGE"); mode == "follow" || mode == "follow-activate" {
		writeServeTestFile(t, "/tmp/linux-stage-request", []byte("ready\n"))
		waitLinuxStageMarker(t, ctx, "follow-waiting", 20*time.Second)
		permits := make([]domain.RouteStagePermit, 0, 3)
		for _, stage := range []domain.NativeStage{domain.PrepareEgress, domain.PrepareReturn, domain.ProtectIngress} {
			var permit domain.RouteStagePermit
			run("issue-route-stage", routeStageIssueRequest{assignment, stage, "linux-follow-" + string(stage), 90}, &permit)
			permits = append(permits, permit)
		}
		prefix := config.ETCD.Root + "/tenants/" + encoded(scope.TenantID) + "/nodes/" + encoded(scope.NodeID) +
			"/namespaces/" + encoded(scope.NamespaceID) + "/route-stages/"
		if mode == "follow-activate" {
			waitLinuxStageMarker(t, ctx, "follow-prepared", 22*time.Second)
			var activation domain.RouteStagePermit
			run("issue-route-stage", routeStageIssueRequest{assignment, domain.ActivateIngress, "linux-follow-activation", 45}, &activation)
			verifyLinuxStageFollowActivation(t, ctx, intent, prefix, permits[2], activation, signers.linux, query, first, second)
			return
		}
		verifyLinuxStageFollower(t, ctx, intent, prefix, permits, signers.linux, query, first, second)
		return
	}
	if linuxStageProtectionFixture() {
		var permit domain.RouteStagePermit
		run("issue-route-stage", routeStageIssueRequest{assignment, domain.ProtectIngress, "linux-native-stage-protect", 60}, &permit)
		if !permit.Valid() || permit.Target.Scope != scope || permit.Assignment != assignment || permit.Target.Stage != domain.ProtectIngress {
			t.Fatal("formal protect permit did not match the Linux release scope")
		}
		prefix := config.ETCD.Root + "/tenants/" + encoded(scope.TenantID) + "/nodes/" + encoded(scope.NodeID) +
			"/namespaces/" + encoded(scope.NamespaceID) + "/route-stages/"
		verifyLinuxStageProtection(t, ctx, scope, intent, prefix, permit, signers.linux, query, first, second)
		return
	}
	var permit, egressPermit domain.RouteStagePermit
	run("issue-route-stage", routeStageIssueRequest{assignment, domain.PrepareEgress, "linux-native-stage-egress", 90}, &egressPermit)
	run("issue-route-stage", routeStageIssueRequest{assignment, domain.PrepareReturn, "linux-native-stage-return", 18}, &permit)
	if !permit.Valid() || permit.Target.Scope != scope || permit.Assignment != assignment {
		t.Fatal("formal permit did not match the Linux release scope")
	}
	writeServeTestJSON(t, filepath.Join(linuxStageFixture, "permit.json"), permit)
	writeServeTestFile(t, "/tmp/linux-stage-request", []byte("ready\n"))
	waitLinuxStageMarker(t, ctx, "receipt-ready", 18*time.Second)

	var proof domain.SignedRouteStageReceipt
	nodeSigner := domain.NodeRecoverySigner{Scope: scope, PublicKey: base64.RawURLEncoding.EncodeToString(signers.linux.Public().(ed25519.PublicKey))}
	if readAuthorizeInput("/tmp/linux-stage-native-receipt.json", &proof, 32<<10) != nil || proof.Verify(permit, nodeSigner) != nil {
		t.Fatal("Linux did not produce the exact signed and authorized native preparation")
	}
	prefix := config.ETCD.Root + "/tenants/" + encoded(scope.TenantID) + "/nodes/" + encoded(scope.NodeID) +
		"/namespaces/" + encoded(scope.NamespaceID) + "/route-stages/"
	egress, err := intent.Get(ctx, prefix+"ready/"+encoded(egressPermit.Target.StepID))
	var measuredEgress domain.SignedRouteStageReceipt
	if err != nil || len(egress.Kvs) != 1 || json.Unmarshal(egress.Kvs[0].Value, &measuredEgress) != nil ||
		measuredEgress.Verify(egressPermit, nodeSigner) != nil || measuredEgress.Receipt.ObservationDigest == proof.Receipt.ObservationDigest {
		t.Fatal("the native Linux egress readiness was not bound to its own exact attempt")
	}
	readLedger := func() (revision, observations int64, observed []byte) {
		t.Helper()
		rows, err := intent.Txn(ctx).Then(
			clientv3.OpGet(prefix+"receipts/"+encoded(permit.OperationID)),
			clientv3.OpGet(prefix+"ready/"+encoded(permit.Target.StepID)),
			clientv3.OpGet(prefix+"observations/"+encoded(permit.Target.StepID)),
		).Commit()
		if err != nil || len(rows.Responses) != 3 {
			t.Fatalf("read the real stage ledger: %v", err)
		}
		history := rows.Responses[0].GetResponseRange().Kvs
		ready := rows.Responses[1].GetResponseRange().Kvs
		observation := rows.Responses[2].GetResponseRange().Kvs
		if len(history) != 1 || len(ready) != 1 || history[0].Version != 1 || ready[0].Version != 1 ||
			history[0].ModRevision != ready[0].ModRevision || !bytes.Equal(history[0].Value, []byte(testJSON(t, proof))) {
			t.Fatal("readiness and immutable signed preparation were not recorded atomically")
		}
		if len(observation) == 0 {
			return ready[0].ModRevision, 0, nil
		}
		if len(observation) != 1 || observation[0].ModRevision <= ready[0].ModRevision {
			t.Fatal("readiness samples overwrote the preparation")
		}
		return ready[0].ModRevision, observation[0].Version, observation[0].Value
	}
	revision, count, _ := readLedger()
	if count != 0 {
		t.Fatal("preparation created a separate refresh sample")
	}
	checkLinuxStageWorkAwaiting(t, ctx, query, release.PlanHash, first, second)

	expiry, err := time.Parse(time.RFC3339Nano, permit.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	waitServeTestWithin(t, ctx, nil, 18*time.Second, "real Linux permit expiry", func() bool { return !time.Now().Before(expiry) })
	nodes := newMixedStageNodeClients(t, serverPEM, machines)
	for _, client := range nodes.authorized[scope] {
		_, err := client.ClaimRouteStage(ctx, &v1.ClaimRouteStageRequest{Permit: []byte(testJSON(t, permit))})
		if status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("formal mTLS accepted the expired installation attempt: %v", err)
		}
	}
	writeServeTestFile(t, "/tmp/linux-stage-refresh", []byte("refresh\n"))
	waitLinuxStageMarker(t, ctx, "refresh-done", 12*time.Second)

	var firstSample, secondSample domain.SignedRouteStageObservation
	if readAuthorizeInput("/tmp/linux-stage-second-observation.json", &firstSample, 32<<10) != nil ||
		readAuthorizeInput("/tmp/linux-stage-native-observation.json", &secondSample, 32<<10) != nil {
		t.Fatal("missing native signed refresh from either replica")
	}
	for _, sample := range []domain.SignedRouteStageObservation{firstSample, secondSample} {
		fresh, err := time.Parse(time.RFC3339Nano, sample.Observation.ObservedAt)
		if err != nil || !fresh.After(expiry) || sample.Verify(nodeSigner) != nil || !sample.Observation.Matches(proof) {
			t.Fatal("Linux refreshed a different measurement or produced an invalid signature")
		}
	}
	sameRevision, observations, observed := readLedger()
	if sameRevision != revision || observations != 2 || !bytes.Equal(observed, []byte(testJSON(t, secondSample))) {
		t.Fatal("native drift added readiness or a valid refresh rewrote the signed preparation")
	}
	checkLinuxStageWorkAwaiting(t, ctx, query, release.PlanHash, first, second)
	t.Logf("real Linux dual-stack PrepareReturn v2 %s recorded one immutable receipt and two post-expiry samples through both formal mTLS listeners; Work stayed awaiting", release.PlanHash)
}

func stageLinuxReturnCredentials(t *testing.T, dir string, config serveConfig, plan compiler.LinuxStagedPlan,
	serverPEM []byte, machines serveTestMachineCertificates, signers mixedReleaseSigners,
) {
	t.Helper()
	if err := os.Mkdir(linuxStageFixture, 0700); err != nil {
		t.Fatal(err)
	}
	var namespace struct{ Device, Inode uint64 }
	if readAuthorizeInput("/tmp/routed-native-scope.json", &namespace, 4096) != nil || namespace.Device == 0 || namespace.Inode == 0 {
		t.Fatal("native Linux namespace proof is missing")
	}
	copyReader := func(label string, etcdConfig serveETCD) serveETCD {
		t.Helper()
		copy := func(suffix string) string {
			t.Helper()
			base := label + suffix
			raw, err := os.ReadFile(filepath.Join(dir, base))
			if err != nil {
				t.Fatal(err)
			}
			defer clear(raw)
			target := filepath.Join(linuxStageFixture, base)
			writeServeTestFile(t, target, raw)
			return target
		}
		etcdConfig.CertFile, etcdConfig.KeyFile = copy("-node.pem"), copy("-node-key.pem")
		if finalTopologyFixture() {
			if len(etcdConfig.Endpoints) != 1 || !strings.HasPrefix(etcdConfig.Endpoints[0], "https://127.0.0.1:") {
				t.Fatal("expected one private GNS3 authority listener")
			}
			etcdConfig.Endpoints = []string{strings.Replace(etcdConfig.Endpoints[0], "127.0.0.1", "10.0.2.2", 1)}
		}
		return etcdConfig
	}
	scope := mixedLinuxScope
	lease := func(chain domain.LinuxRouteChain, hook string, priority int) linuxnft.BlockLease {
		return linuxnft.BlockLease{TenantID: scope.TenantID, NodeID: scope.NodeID, Namespace: scope.NamespaceID,
			Device: namespace.Device, Inode: namespace.Inode, LeaseID: chain.LeaseID, Table: chain.Table,
			Chain: chain.Chain, HookChain: hook, Priority: priority}
	}
	operator := blockAuthorityConfig{Intent: copyReader("intent", config.ETCD), Recovery: config.Recovery}
	operator.Recovery.ETCD = copyReader("recovery", config.Recovery.ETCD)
	workEndpoint := func(name string, machine tls.Certificate) nodeReceiptEndpoint {
		t.Helper()
		certFile, keyFile := filepath.Join(linuxStageFixture, name+".pem"), filepath.Join(linuxStageFixture, name+"-key.pem")
		key, err := x509.MarshalPKCS8PrivateKey(machine.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(key)
		writeServeTestFile(t, certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: machine.Certificate[0]}))
		writeServeTestFile(t, keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
		return nodeReceiptEndpoint{Address: pfReceiptFirst, CAPEM: string(serverPEM), CertFile: certFile, KeyFile: keyFile}
	}
	native := nodeLinuxReturnConfig{Authority: operator, Scope: scope, Receiver: workEndpoint("work", machines.authorized),
		RoutedExecutor: agent.RoutedExecutor{ReturnTable: plan.Return.Table, JournalDirectory: "/tmp/linux-stage-journal",
			NFTPath: "/tmp/native-toolkit/nft", Leases: linuxnft.RoutedLease{Prerouting: lease(plan.Program.Prerouting, "pre", -150),
				Forwarding: lease(plan.Program.Forwarding, "forward_guard", 0)}}}
	if finalTopologyFixture() {
		native.Receiver.Address = "10.0.2.2:8555"
		native.Receiver.ServerName = "127.0.0.1"
	}
	if linuxStageProtectionFixture() {
		native.NFTPath = "/tmp/linux-stage-protect-nft"
	}
	if linuxStageActivationFixture() || os.Getenv("SWITCHYARD_MIXED_NATIVE_FAULT") == "linux-unsigned" || os.Getenv("SWITCHYARD_MIXED_NATIVE_FAULT") == "upgrade" {
		native.NFTPath = "/tmp/linux-stage-activate-nft"
	}
	if os.Getenv("SWITCHYARD_MIXED_NATIVE_FAULT") == "opnsense-confirmed" {
		native.NFTPath = "/tmp/mixed-guard-nft"
	}
	writeServeTestJSON(t, filepath.Join(linuxStageFixture, "first.json"), native)
	writeServeTestFile(t, filepath.Join(linuxStageFixture, "signing.seed"), signers.linux.Seed())
	if os.Getenv("SWITCHYARD_SERVE_TEST_MODE") == mixedNativeMode {
		peer := native
		peer.Receiver.Address = pfReceiptSecond
		if finalTopologyFixture() {
			peer.Receiver.Address = "10.0.2.2:8557"
		}
		writeServeTestJSON(t, filepath.Join(linuxStageFixture, "second.json"), peer)
		return
	}
	peer, foreign, badTable := native, native, native
	peer.Receiver.Address = pfReceiptSecond
	foreign.Receiver = workEndpoint("foreign", machines.unassigned)
	badTable.ReturnTable++
	writeServeTestJSON(t, filepath.Join(linuxStageFixture, "second.json"), peer)
	writeServeTestJSON(t, filepath.Join(linuxStageFixture, "foreign.json"), foreign)
	writeServeTestJSON(t, filepath.Join(linuxStageFixture, "wrong-table.json"), badTable)
	writeServeTestFile(t, filepath.Join(linuxStageFixture, "foreign.seed"), signers.pf.Seed())
}

func waitLinuxStageMarker(t *testing.T, ctx context.Context, stage string, duration time.Duration) {
	t.Helper()
	waitServeTestWithin(t, ctx, nil, duration, "native Linux "+stage, func() bool {
		_, err := os.Stat("/tmp/linux-stage-" + stage)
		return err == nil
	})
}

func checkLinuxStageWorkAwaiting(t *testing.T, ctx context.Context, query, hash string, clients ...*http.Client) {
	t.Helper()
	for _, client := range clients {
		code, body := serveTestRequest(t, ctx, client, http.MethodGet, "/v1/commit-work"+query, nil, false)
		var work v1.GetCommitWorkResponse
		if code != http.StatusOK || protojson.Unmarshal(body, &work) != nil || work.PlanHash != hash ||
			work.GetRoutedInstallation().GetPhase() != v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_AWAITING_CONFIRMATION ||
			len(work.GetRoutedInstallation().GetNodes()) != 2 {
			t.Fatalf("a return stage changed the installed Work or Work was unavailable: %d %s", code, body)
		}
	}
}

//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/domain"
	workservice "switchyard/internal/service/work"
)

const routedWorkControlAddress = "198.18.254.1"
const routedWorkReceiptPeer = "127.0.0.1:8557"

func routedReceiptTestPrincipals(machines serveTestMachineCertificates) []workservice.RoutedReceiptPrincipal {
	return []workservice.RoutedReceiptPrincipal{
		{CertificateSHA256: serveTestDigest(machines.authorized.Certificate[0]), Scope: domain.NodeRecoveryScope{
			TenantID: "tenant-a", NodeID: "router", NamespaceID: "test-router"}},
		{CertificateSHA256: serveTestDigest(machines.unassigned.Certificate[0]), Scope: domain.NodeRecoveryScope{
			TenantID: "tenant-a", NodeID: "router-foreign", NamespaceID: "test-router-second"}},
	}
}

func secondRouterEndpoint(endpoint string) string {
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(endpoint, "https://"))
	return "https://" + net.JoinHostPort(routedWorkControlAddress, port)
}

func routedTestNamespace(mode string, index int) string {
	if routedMultiServeMode(mode) && index == 1 {
		return "test-router-second"
	}
	return "test-router"
}

func serveTestRoutedWork(t *testing.T, ctx context.Context, dir string, config serveConfig, intent, authority *clientv3.Client,
	first, second *http.Client, work *v1.GetCommitWorkResponse, serverPEM []byte, machines serveTestMachineCertificates,
	inputs domain.CompilationInputs, policy []byte,
) {
	t.Helper()
	tenant, resource := work.TenantId, work.ResourceId
	encode := func(id string) string { return base64.RawURLEncoding.EncodeToString([]byte(id)) }
	scope := config.ETCD.Root + "/tenants/" + encode(tenant)
	current := scope + "/resources/" + encode(resource) + "/current"
	common := []string{config.ETCD.Root + "/authority/writer-head", current, current + "-compilation-inputs-generation"}
	permit := func(node, namespace, operation string) domain.RoutedPlanPermit {
		return domain.RoutedPlanPermit{TenantID: tenant, NodeID: node, NamespaceID: namespace, OperationID: operation,
			AuthorityEpoch: config.Recovery.Epoch, AuthorityGeneration: 1, NodeFence: 1,
			ReleaseResourceID: resource, ReleaseWorkID: work.WorkId, TargetRevision: work.Revision,
			InputGeneration: 2, PlanHash: work.PlanHash, ArtifactDigest: work.ArtifactDigest,
			ExpiresAt: time.Now().Add(time.Minute).UTC().Format(time.RFC3339),
			Leases:    domain.RoutedPlanLeases{Prerouting: "classified", Forwarding: "guarded", Egresses: []string{"routed-v4", "routed-v6"}}}
	}
	permits := []domain.RoutedPlanPermit{permit("router", "test-router", "work-first"),
		permit("router-foreign", "test-router-second", "work-second")}
	keys := func(p domain.RoutedPlanPermit) []string {
		return append(append([]string{}, common...), scope+"/nodes/"+encode(p.NodeID)+"/namespaces/"+encode(p.NamespaceID)+"/routed-current",
			scope+"/routed-operations/"+encode(p.OperationID))
	}
	serveTestNodeACL(t, ctx, intent, "intent", keys(permits[0])...)
	addServeTestRoutedNodeReader(t, ctx, intent, "intent", keys(permits[1])...)
	headKeys := []string{config.Recovery.HeadKey, config.Recovery.HeadKey + "/epochs/" + encode(config.Recovery.Epoch)}
	serveTestNodeACL(t, ctx, authority, "recovery", headKeys...)
	addServeTestRoutedNodeReader(t, ctx, authority, "recovery", headKeys...)

	writer := blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery}
	operator := filepath.Join(dir, "work-operator.json")
	writeServeTestJSON(t, operator, writer)
	permitFile, readerFile := filepath.Join(dir, "work-permit.json"), filepath.Join(dir, "work-node.json")
	for i, p := range permits {
		writeServeTestJSON(t, permitFile, p)
		if data, err := exec.CommandContext(ctx, "/tmp/switchyard", "authorize-routed", "--config", operator, "--permit", permitFile).CombinedOutput(); err != nil {
			t.Fatalf("could not assign published target %d: %v %s", i, err, data)
		}
		name, nodeDir, scopePath := "node", "/tmp/switchyard-routed-fixture", "/tmp/routed-native-scope.json"
		if i == 1 {
			name, nodeDir, scopePath = "node-second", "/tmp/switchyard-routed-second", "/tmp/routed-second-scope.json"
		}
		reader := nodeRoutedPlanConfig{Authority: writer, Request: etcd.RoutedPlanRequest{TenantID: tenant, NodeID: p.NodeID,
			NamespaceID: p.NamespaceID, OperationID: p.OperationID, NodeFence: p.NodeFence, Leases: p.Leases}}
		reader.Authority.Intent.CertFile = filepath.Join(dir, "intent-"+name+".pem")
		reader.Authority.Intent.KeyFile = filepath.Join(dir, "intent-"+name+"-key.pem")
		reader.Authority.Recovery.ETCD.CertFile = filepath.Join(dir, "recovery-"+name+".pem")
		reader.Authority.Recovery.ETCD.KeyFile = filepath.Join(dir, "recovery-"+name+"-key.pem")
		writeServeTestJSON(t, readerFile, reader)
		out, err := exec.CommandContext(ctx, "/tmp/switchyard", "node-routed-plan", "--config", readerFile).Output()
		var assignment etcd.RoutedAssignment
		if err != nil || json.Unmarshal(out, &assignment) != nil || assignment.Permit.OperationID != p.OperationID {
			t.Fatalf("read-only node did not receive its projected assignment: %v", err)
		}
		other := permits[1-i]
		wrong := reader
		wrong.Request.NodeID, wrong.Request.NamespaceID, wrong.Request.OperationID = other.NodeID, other.NamespaceID, other.OperationID
		writeServeTestJSON(t, readerFile, wrong)
		if err := exec.CommandContext(ctx, "/tmp/switchyard", "node-routed-plan", "--config", readerFile).Run(); err == nil {
			t.Fatal("one router read another router's assignment")
		}
		if i == 1 {
			reader.Authority.Intent.Endpoints = []string{secondRouterEndpoint(config.ETCD.Endpoints[0])}
			reader.Authority.Recovery.ETCD.Endpoints = []string{secondRouterEndpoint(config.Recovery.ETCD.Endpoints[0])}
		}
		writeServeRoutedNodeConfig(t, reader, assignment, nodeDir, scopePath, false)
	}

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(serverPEM) {
		t.Fatal("could not load real Work TLS root")
	}
	connect := func(endpoint string, certificate tls.Certificate) *grpc.ClientConn {
		t.Helper()
		conn, err := grpc.NewClient("passthrough:///"+endpoint,
			grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
				MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{certificate},
			})))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	firstNode := connect(config.GRPC.Work, machines.authorized)
	secondNode := connect(config.GRPC.Work, machines.unassigned)
	machine := v1.NewWorkServiceClient(firstNode)
	nodeCerts := []tls.Certificate{machines.authorized, machines.unassigned}
	nodeIngress := []v1.RoutedReceiptServiceClient{v1.NewRoutedReceiptServiceClient(firstNode), v1.NewRoutedReceiptServiceClient(secondNode)}
	foreign := v1.NewRoutedReceiptServiceClient(connect(config.GRPC.Work, machines.bystander))
	request := &v1.GetCommitWorkRequest{TenantId: tenant, ResourceId: resource, WorkId: work.WorkId}
	if out, err := v1.NewWorkServiceClient(secondNode).GetCommitWork(ctx, request); status.Code(err) != codes.PermissionDenied || out != nil {
		t.Fatalf("unassigned machine received installed scope evidence: %v", err)
	}
	path := "/v1/commit-work?tenantId=" + tenant + "&resourceId=" + resource + "&workId=" + work.WorkId
	check := func(phase v1.RoutedInstallationPhase, confirmed int) {
		t.Helper()
		code, raw := serveTestRequest(t, ctx, second, http.MethodGet, path, nil, false)
		var browser v1.GetCommitWorkResponse
		grpcWork, err := machine.GetCommitWork(ctx, request)
		if code != http.StatusOK || protojson.Unmarshal(raw, &browser) != nil || err != nil || !proto.Equal(&browser, grpcWork) {
			t.Fatalf("real HTTP and mTLS Work disagreed: HTTP %d, gRPC %v", code, err)
		}
		state := browser.GetRoutedInstallation()
		if state.GetPhase() != phase || state.GetDesiredRevision() != 1 || len(state.GetNodes()) != len(permits) {
			t.Fatalf("Work did not report expected phase %s: %s", phase, state)
		}
		for i, node := range state.Nodes {
			p := permits[i]
			if node.NodeId != p.NodeID || node.NamespaceId != p.NamespaceID {
				t.Fatal("Work reported a foreign installation scope")
			}
			if i < confirmed {
				if node.Phase != v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED || node.ConfirmedRevision != 1 ||
					len(node.ObservedDigest) != 64 {
					t.Fatal("recorded native readback was not represented in Work")
				}
			} else if node.Phase != v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_AWAITING_CONFIRMATION ||
				node.ConfirmedRevision != 0 || node.ObservedDigest != "" {
				t.Fatal("an unmeasured node was falsely reported installed")
			}
		}
	}
	check(v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_AWAITING_CONFIRMATION, 0)
	browser := os.Getenv("SWITCHYARD_ROUTED_WORK_BROWSER") == "1"
	if browser {
		writeServeTestFile(t, "/tmp/console-ready", []byte("ready\n"))
		serveRoutedBrowserStage(t, ctx, "awaiting", work.WorkId)
	}
	writeServeTestFile(t, "/tmp/routed-work-configured", []byte("ready\n"))
	var receipts [2]domain.SignedRoutedInstallation
	for i, stage := range []string{"first", "second"} {
		waitRoutedPreflight(t, ctx, "work-"+stage)
		receipt := readServeTestRoutedReceipt(t, "/tmp/routed-work-"+stage+".json", 1)
		receipts[i] = receipt
		send := func(client v1.RoutedReceiptServiceClient, raw []byte, want codes.Code) {
			t.Helper()
			out, err := client.RecordRoutedReceipt(ctx, &v1.RecordRoutedReceiptRequest{SignedReceipt: raw})
			if status.Code(err) != want || (out != nil) != (want == codes.OK) {
				t.Fatalf("receipt on actual serve listener returned %v, want %s", err, want)
			}
		}
		raw := []byte(testJSON(t, receipt))
		send(nodeIngress[1-i], raw, codes.PermissionDenied)
		send(foreign, raw, codes.PermissionDenied)
		forged := receipt
		forged.Installation.RouteDigest = strings.Repeat("a", 64)
		send(nodeIngress[i], []byte(testJSON(t, forged)), codes.FailedPrecondition)
		send(nodeIngress[i], append([]byte(" "), raw...), codes.InvalidArgument)
		send(nodeIngress[i], raw, codes.OK)
		key := scope + "/routed-receipts/" + encode(permits[i].OperationID)
		before, err := intent.Get(ctx, key)
		if err != nil || len(before.Kvs) != 1 {
			t.Fatal("receipt acknowledgement did not follow the durable write")
		}
		otherReplica := v1.NewRoutedReceiptServiceClient(connect(routedWorkReceiptPeer, nodeCerts[i]))
		send(otherReplica, raw, codes.OK)
		after, err := intent.Get(ctx, key)
		if err != nil || len(after.Kvs) != 1 || before.Kvs[0].ModRevision != after.Kvs[0].ModRevision {
			t.Fatal("exact receipt replay on the other replica rewrote durable history")
		}
		phase := v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_PARTIAL
		if i == 1 {
			phase = v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED
		}
		check(phase, i+1)
		writeServeTestFile(t, "/tmp/routed-work-verified-"+stage, []byte("ready\n"))
		if browser {
			serveRoutedBrowserStage(t, ctx, []string{"partial", "confirmed"}[i], work.WorkId)
		}
	}
	t.Log("two native node receipts reached official mTLS serve listeners and replayed across replicas; wrong scopes, unassigned certificates, forged signatures and malformed envelopes were rejected")
	if code, _ := serveTestRequest(t, ctx, first, http.MethodGet, strings.Replace(path, "tenant-a", "tenant-b", 1), nil, false); code != http.StatusForbidden {
		t.Fatalf("another tenant obtained installation status: HTTP %d", code)
	}
	t.Log("both official Work transports reported waiting, partial and confirmed for two real isolated routers, with per-scope revision and readback digests")
	// A valid-looking watermark is insufficient when its paired immutable
	// receipt is unavailable. Keep the unaffected node's proven status.
	receipt := scope + "/routed-receipts/" + encode(permits[1].OperationID)
	if browser {
		inputs = prepareAutomaticRoutedInputs(t, inputs, receipts)
		registerServeCompilationInputs(t, ctx, dir, config, inputs)
		next := publishRoutedVersion(t, ctx, first, second, inputs, policy, permits[0], "console-routed-version-two")
		if _, err := nodeIngress[0].RecordRoutedReceipt(ctx, &v1.RecordRoutedReceiptRequest{
			SignedReceipt: []byte(testJSON(t, receipts[0])),
		}); err != nil {
			t.Fatalf("could not replay actual historical receipt after a new publication: %v", err)
		}
		serveRoutedBrowserStage(t, ctx, "superseded", work.WorkId, next.ReleaseWorkID)
		if _, err := intent.Delete(ctx, receipt); err != nil {
			t.Fatal(err)
		}
		serveRoutedBrowserStage(t, ctx, "unknown", next.ReleaseWorkID)
		t.Log("Chromium checked actual signed receipts, network loss and recovery, an old receipt after a new publication, missing receipt and access denial on the delivered Work page")
		return
	}
	if _, err := intent.Delete(ctx, receipt); err != nil {
		t.Fatal(err)
	}
	out, err := machine.GetCommitWork(ctx, request)
	state := out.GetRoutedInstallation()
	if err != nil || state.GetPhase() != v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_UNKNOWN || len(state.GetNodes()) != 2 ||
		state.Nodes[0].GetConfirmedRevision() != 1 || state.Nodes[1].GetConfirmedRevision() != 0 {
		t.Fatalf("removed proof was treated as a confirmed installation: %v %s", err, state)
	}
	t.Log("actual immutable receipt deletion produced unknown on the affected node while retaining the other node's valid observation")
}

func serveRoutedBrowserStage(t *testing.T, ctx context.Context, stage string, workIDs ...string) {
	t.Helper()
	writeServeTestFile(t, "/tmp/console-ready", []byte("ready\n"))
	writeServeTestFile(t, "/tmp/console-entries-"+stage+".json", []byte(testJSON(t, workIDs)))
	waitRoutedPreflight(t, ctx, "console-"+stage)
}

func addServeTestRoutedNodeReader(t *testing.T, ctx context.Context, store *clientv3.Client, label string, keys ...string) {
	t.Helper()
	role, identity := "fixture-node-second", label+"-node-second"
	if _, err := store.RoleAdd(ctx, role); err != nil {
		t.Fatal(err)
	}
	for _, key := range keys {
		if _, err := store.RoleGrantPermission(ctx, role, key, "", clientv3.PermissionType(clientv3.PermRead)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.UserAddWithOptions(ctx, identity, "", &clientv3.UserAddOptions{NoPassword: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UserGrantRole(ctx, identity, role); err != nil {
		t.Fatal(err)
	}
}

//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func serveTestRoutedWatch(t *testing.T, ctx context.Context, dir string, config serveConfig, intent, authority *clientv3.Client,
	browser *http.Client, work *v1.GetCommitWorkResponse, plan compiler.LinuxHostNativePlan, serverPEM []byte, certificate tls.Certificate,
) {
	t.Helper()
	const node, namespace, operation = "router", "test-router", "watch-routed"
	const nodeDir = "/tmp/switchyard-routed-fixture"
	encode := base64.RawURLEncoding.EncodeToString
	scope := config.ETCD.Root + "/tenants/" + encode([]byte(work.TenantId))
	current := scope + "/resources/" + encode([]byte(work.ResourceId)) + "/current"
	assignment := scope + "/nodes/" + encode([]byte(node)) + "/namespaces/" + encode([]byte(namespace)) + "/routed-current"
	serveTestNodeACL(t, ctx, intent, "intent", config.ETCD.Root+"/authority/writer-head", current, assignment,
		current+"-compilation-inputs-generation", scope+"/routed-operations/"+encode([]byte(operation)))
	serveTestNodeACL(t, ctx, authority, "recovery", config.Recovery.HeadKey,
		config.Recovery.HeadKey+"/epochs/"+encode([]byte(config.Recovery.Epoch)))
	p := domain.RoutedPlanPermit{TenantID: work.TenantId, NodeID: node, NamespaceID: namespace, OperationID: operation,
		AuthorityEpoch: config.Recovery.Epoch, AuthorityGeneration: 1, NodeFence: 1, TargetRevision: work.Revision,
		ReleaseResourceID: work.ResourceId, ReleaseWorkID: work.WorkId, InputGeneration: 2, PlanHash: work.PlanHash,
		ArtifactDigest: work.ArtifactDigest,
		Leases:         domain.RoutedPlanLeases{Prerouting: "classified", Forwarding: "guarded", Egresses: []string{"routed-v4", "routed-v6"}}}
	writer := blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery}
	reader := nodeRoutedPlanConfig{Authority: writer}
	reader.Authority.Intent.CertFile = filepath.Join(dir, "intent-node.pem")
	reader.Authority.Intent.KeyFile = filepath.Join(dir, "intent-node-key.pem")
	reader.Authority.Recovery.ETCD.CertFile = filepath.Join(dir, "recovery-node.pem")
	reader.Authority.Recovery.ETCD.KeyFile = filepath.Join(dir, "recovery-node-key.pem")
	native := writeServeRoutedNodeConfig(t, reader, etcd.RoutedAssignment{Permit: p, Artifact: compiler.LinuxHostNodeArtifact{Plan: plan}},
		nodeDir, "/tmp/routed-native-scope.json", true)
	watch := writeServeRoutedWatchConfig(t, nodeDir, "/tmp/routed-signing.seed", config.GRPC.Work, certificate, serverPEM, native, p)
	readerAuthority, nodeClient, closeReader, err := openActiveNodeAuthority(ctx, reader.Authority)
	if err != nil {
		t.Fatal(err)
	}
	defer closeReader()
	feed, err := etcd.NewRoutedNodeFeed(readerAuthority, nodeClient, config.ETCD.Root, watch.Scope, p.Leases)
	if err != nil {
		t.Fatal(err)
	}
	old, err := feed.Read(ctx)
	if err != nil || old.Pending != nil || old.Revision == 0 {
		t.Fatalf("read-only node did not obtain the empty initial queue: %v", err)
	}
	writeServeTestFile(t, "/tmp/routed-preflight-ready", []byte("ready\n"))
	waitRoutedPreflight(t, ctx, "watch-waiting")
	expires := time.Now().Add(15 * time.Second).UTC().Truncate(time.Second)
	p.ExpiresAt = expires.Format(time.RFC3339)
	operator, permitFile := filepath.Join(dir, "watch-writer.json"), filepath.Join(dir, "watch-permit.json")
	writeServeTestJSON(t, operator, writer)
	writeServeTestJSON(t, permitFile, p)
	if output, err := exec.CommandContext(ctx, "/tmp/switchyard", "authorize-routed", "--config", operator, "--permit", permitFile).CombinedOutput(); err != nil {
		t.Fatalf("real control plane could not assign the watching node: %v %s", err, output)
	}
	waitRoutedPreflight(t, ctx, "watch-killed")
	check := func(phase v1.RoutedInstallationPhase) {
		t.Helper()
		query := "/v1/commit-work?tenantId=" + work.TenantId + "&resourceId=" + work.ResourceId + "&workId=" + work.WorkId
		code, raw := serveTestRequest(t, ctx, browser, http.MethodGet, query, nil, false)
		var response v1.GetCommitWorkResponse
		if code != http.StatusOK || protojson.Unmarshal(raw, &response) != nil || response.GetRoutedInstallation().GetPhase() != phase {
			t.Fatalf("actual Work expected %s after watch recovery, HTTP %d: %s", phase, code, raw)
		}
	}
	check(v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_AWAITING_CONFIRMATION)
	marker, err := intent.Put(ctx, config.ETCD.Root+"/isolated-watch-compaction", "after-crash")
	if err != nil || marker.Header.Revision <= old.Revision+1 {
		t.Fatal("could not advance the real etcd revision past the stopped watch")
	}
	if _, err := intent.Compact(ctx, marker.Header.Revision); err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 5*time.Second)
	err = feed.Wait(short, old.Revision)
	cancel()
	if !errors.Is(err, rpctypes.ErrCompacted) {
		t.Fatalf("real watch discarded old revision without reporting actual compaction: %v", err)
	}
	fresh, err := feed.Read(ctx)
	if err != nil || fresh.Revision < marker.Header.Revision || fresh.Pending == nil || fresh.Pending.OperationID != p.OperationID {
		t.Fatalf("fresh fenced snapshot did not recover the pending operation after actual compaction: %v", err)
	}
	t.Log("real etcd rejected the compacted watch cursor and a new linearizable snapshot still contained the pending operation")
	writeServeTestFile(t, "/tmp/routed-preflight-watch-resume", []byte("ready\n"))
	waitRoutedPreflight(t, ctx, "watch-confirmed")
	check(v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED)
	receiptKey := scope + "/routed-receipts/" + encode([]byte(operation))
	first, err := intent.Get(ctx, receiptKey)
	if err != nil || len(first.Kvs) != 1 {
		t.Fatal("the actual watching node did not send its receipt to serve")
	}
	waitServeTestWithin(t, ctx, nil, 20*time.Second, "the actual operation permit to expire", func() bool {
		return !time.Now().Before(expires)
	})
	if _, err := readerAuthority.ReadRoutedPlan(ctx, nodeClient, config.ETCD.Root, *fresh.Pending); !errors.Is(err, etcd.ErrRoutedPermit) {
		t.Fatalf("the expired permit remained executable: %v", err)
	}
	writeServeTestFile(t, "/tmp/routed-preflight-watch-replay", []byte("ready\n"))
	waitRoutedPreflight(t, ctx, "watch-replayed")
	after, err := intent.Get(ctx, receiptKey)
	if err != nil || len(after.Kvs) != 1 || first.Kvs[0].ModRevision != after.Kvs[0].ModRevision {
		t.Fatal("restart after acknowledgement did not replay the exact durable receipt")
	}
	check(v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED)
	t.Log("the restarted node replayed the durable receipt with an expired, non-executable permit; the immutable etcd revision stayed the same")
	if _, err := intent.Delete(ctx, receiptKey); err != nil {
		t.Fatal(err)
	}
	writeServeTestFile(t, "/tmp/routed-preflight-watch-missing-history", []byte("ready\n"))
	waitRoutedPreflight(t, ctx, "watch-rejected")
	missing, err := intent.Get(ctx, receiptKey)
	if err != nil || len(missing.Kvs) != 0 {
		t.Fatal("the expired receipt recreated missing history")
	}
	check(v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_UNKNOWN)
	t.Log("the same authentic expired receipt could not create a new confirmation after its immutable history was removed")
}

func writeServeRoutedWatchConfig(t *testing.T, nodeDir, seedSource, receiver string, certificate tls.Certificate, serverPEM []byte,
	native nodeRoutedPreparationConfig, permit domain.RoutedPlanPermit,
) nodeRoutedWatchConfig {
	t.Helper()
	seed, err := os.ReadFile(seedSource)
	if err != nil {
		t.Fatal(err)
	}
	seedPath := filepath.Join(nodeDir, "receipt.seed")
	writeServeTestFile(t, seedPath, seed)
	clear(seed)
	keyDER, err := x509.MarshalPKCS8PrivateKey(certificate.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(nodeDir, "receipt.pem"), filepath.Join(nodeDir, "receipt-key.pem")
	writeServeTestFile(t, certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]}))
	writeServeTestFile(t, keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	clear(keyDER)
	watch := nodeRoutedWatchConfig{Authority: native.Authority, Scope: permit.RecoveryScope(), EgressLeases: permit.Leases.Egresses,
		SigningKey: seedPath, RoutedExecutor: native.RoutedExecutor, Receipt: nodeReceiptEndpoint{
			Address: receiver, CAPEM: string(serverPEM), CertFile: certPath, KeyFile: keyPath}}
	writeServeTestJSON(t, filepath.Join(nodeDir, "watch.json"), watch)
	return watch
}

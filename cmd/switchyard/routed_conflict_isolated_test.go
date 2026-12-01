//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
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
	"switchyard/internal/domain"
)

func serveTestRoutedConflict(t *testing.T, ctx context.Context, dir string, config serveConfig, store *clientv3.Client,
	first, second *http.Client, work *v1.GetCommitWorkResponse, serverPEM []byte, machines serveTestMachineCertificates,
	replicas routedSchedulingReplicas, nodeKeys [2]string, upstreamReader blockAuthorityConfig,
) {
	t.Helper()
	initial := latestAutomaticRoutedReceipts(t, ctx, store, nodeKeys, 1)
	up, down := initial[0].Installation.Permit, initial[1].Installation.Permit
	conflict := nodeKeys[1] + "/routed-conflict"
	history := conflict + "/" + base64.RawURLEncoding.EncodeToString([]byte(down.OperationID))
	gate, watermark := nodeKeys[1]+"/routed-ready", nodeKeys[1]+"/routed-confirmed"
	request := &v1.GetCommitWorkRequest{TenantId: work.TenantId, ResourceId: work.ResourceId, WorkId: work.WorkId}
	path := "/v1/commit-work?tenantId=" + request.TenantId + "&resourceId=" + request.ResourceId + "&workId=" + request.WorkId
	read := func() *clientv3.TxnResponse {
		t.Helper()
		out, err := store.Txn(ctx).Then(clientv3.OpGet(conflict), clientv3.OpGet(history), clientv3.OpGet(gate), clientv3.OpGet(watermark)).Commit()
		if err != nil || len(out.Responses) != 4 {
			t.Fatal("could not read actual conflict and readiness records")
		}
		return out
	}
	before := read()
	oldWatermark := before.Responses[3].GetResponseRange().Kvs[0]
	writeServeTestFile(t, "/tmp/routed-preflight-conflict-edit", []byte("ready\n"))
	waitRoutedPreflight(t, ctx, "conflict-reported")
	observed := read()
	active, archived := observed.Responses[0].GetResponseRange().Kvs, observed.Responses[1].GetResponseRange().Kvs
	if len(active) != 1 || len(archived) != 1 || len(observed.Responses[2].GetResponseRange().Kvs) != 0 ||
		active[0].ModRevision != archived[0].CreateRevision || !bytes.Equal(active[0].Value, archived[0].Value) ||
		observed.Responses[3].GetResponseRange().Kvs[0].ModRevision != oldWatermark.ModRevision {
		t.Fatal("the actual conflict failed to atomically withdraw readiness and preserve the original watermark")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(serverPEM) {
		t.Fatal("fixture TLS root did not load")
	}
	connect := func(address string, cert tls.Certificate) *grpc.ClientConn {
		t.Helper()
		conn, err := grpc.NewClient("passthrough:///"+address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{cert},
		})))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	other := replicas.configs[0].GRPC.Work
	downstream := v1.NewRoutedReceiptServiceClient(connect(other, machines.unassigned))
	upstreamConn := connect(other, machines.authorized)
	upstream := v1.NewRoutedReceiptServiceClient(upstreamConn)
	raw := active[0].Value
	send := func(client v1.RoutedReceiptServiceClient, raw []byte, want codes.Code) {
		t.Helper()
		_, err := client.RecordRoutedConflict(ctx, &v1.RecordRoutedConflictRequest{SignedConflict: raw})
		if status.Code(err) != want {
			t.Fatalf("conflict reporter returned %v, want %v", err, want)
		}
	}
	send(upstream, raw, codes.PermissionDenied)
	send(downstream, append([]byte(" "), raw...), codes.InvalidArgument)
	var altered domain.SignedRoutedConflict
	if json.Unmarshal(raw, &altered) != nil {
		t.Fatal("invalid recorded signed conflict")
	}
	altered.Observation.NativeDigest = strings.Repeat("f", 64)
	forged, _ := json.Marshal(altered)
	send(downstream, forged, codes.FailedPrecondition)
	send(downstream, raw, codes.OK)
	if _, err := downstream.RecordRoutedReceipt(ctx, &v1.RecordRoutedReceiptRequest{SignedReceipt: oldWatermark.Value}); err != nil {
		t.Fatalf("exact original receipt replay should remain readable: %v", err)
	}
	if again := read(); len(again.Responses[2].GetResponseRange().Kvs) != 0 ||
		again.Responses[0].GetResponseRange().Kvs[0].ModRevision != active[0].ModRevision {
		t.Fatal("an exact replay rewrote the audit or re-enabled readiness")
	}
	checkWork := func(want v1.RoutedInstallationPhase, reason string) {
		t.Helper()
		for _, browser := range []*http.Client{first, second} {
			code, data := serveTestRequest(t, ctx, browser, http.MethodGet, path, nil, false)
			var got v1.GetCommitWorkResponse
			if code != http.StatusOK || protojson.Unmarshal(data, &got) != nil || got.GetRoutedInstallation().GetPhase() != want ||
				len(got.GetRoutedInstallation().GetNodes()) != 2 || got.RoutedInstallation.Nodes[1].ConflictReason != reason ||
				got.RoutedInstallation.Nodes[1].ConfirmedRevision != 1 || got.RoutedInstallation.Nodes[0].Phase != v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED {
				t.Fatalf("official Work reported the wrong scope or phase: %d %s", code, data)
			}
			if reason != "" && got.RoutedInstallation.Nodes[1].Phase != v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFLICTED {
				t.Fatal("the reported downstream conflict was hidden by its historical confirmation")
			}
			machine, err := v1.NewWorkServiceClient(upstreamConn).GetCommitWork(ctx, request)
			if err != nil || !proto.Equal(machine, &got) {
				t.Fatalf("HTTP and mTLS Work diverged: %v", err)
			}
		}
	}
	checkWork(v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFLICTED, domain.RoutedConflictOwnedChain)
	assertOldAutomaticRoutedPermit(t, ctx, config.ETCD.Root, upstreamReader, up)
	next := up
	next.NodeFence++
	next.OperationID = "conflict-recovered-upstream"
	operator, permitFile := filepath.Join(dir, "conflict-operator.json"), filepath.Join(dir, "conflict-permit.json")
	writeServeTestJSON(t, operator, blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery})
	issue := func() ([]byte, error) {
		next.ExpiresAt = time.Now().Add(time.Minute).UTC().Format(time.RFC3339)
		writeServeTestJSON(t, permitFile, next)
		return exec.CommandContext(ctx, "/tmp/switchyard", "authorize-routed", "--config", operator, "--permit", permitFile).CombinedOutput()
	}
	if detail, err := issue(); err == nil || !bytes.Contains(detail, []byte("routed prerequisite is not currently confirmed")) {
		t.Fatalf("official issuer did not reject a real new upstream permit during conflict: %v %s", err, detail)
	}
	if os.Getenv("SWITCHYARD_ROUTED_WORK_BROWSER") == "2" {
		writeServeTestFile(t, "/tmp/console-ready", []byte("ready\n"))
		serveRoutedBrowserStage(t, ctx, "conflicted", work.WorkId)
	}
	writeServeTestFile(t, "/tmp/routed-preflight-conflict-repair", []byte("ready\n"))
	waitServeTestWithin(t, ctx, nil, 32*time.Second, "a fresh downstream native confirmation", func() bool {
		data := read()
		ready := data.Responses[2].GetResponseRange().Kvs
		return len(ready) == 1 && ready[0].ModRevision > active[0].ModRevision
	})
	after := read()
	latest := latestAutomaticRoutedReceipts(t, ctx, store, nodeKeys, 1)[1].Installation.Permit
	if latest.NodeFence != down.NodeFence+1 || latest.OperationID == down.OperationID ||
		len(after.Responses[0].GetResponseRange().Kvs) != 0 || !bytes.Equal(after.Responses[1].GetResponseRange().Kvs[0].Value, raw) {
		t.Fatal("repair did not restore readiness under a fresh fence while preserving the historical conflict")
	}
	send(downstream, raw, codes.FailedPrecondition)
	if data := read().Responses[2].GetResponseRange().Kvs; len(data) != 1 || data[0].ModRevision != after.Responses[2].GetResponseRange().Kvs[0].ModRevision {
		t.Fatal("a stale conflict withdrew the newly confirmed downstream gate")
	}
	checkWork(v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED, "")
	if detail, err := issue(); err != nil {
		t.Fatalf("official issuer refused the new upstream permit after recovery: %v %s", err, detail)
	}
	waitRoutedPreflight(t, ctx, "conflict-upstream-installed")
	checkWork(v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED, "")
	if os.Getenv("SWITCHYARD_ROUTED_WORK_BROWSER") == "2" {
		serveRoutedBrowserStage(t, ctx, "recovered", work.WorkId)
	}
	t.Log("the actual downstream signed conflict withdrew its gate on both replicas; the renewed downstream fence enabled the upstream permit, and the old signed conflict could not withdraw the new gate")
}

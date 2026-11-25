//go:build switchyard_isolated_test

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/s3release"
	"switchyard/internal/domain"
)

type serveTestReleaseStorage struct {
	config      *releaseObjectsConfig
	credentials releaseObjectCredentials
	dir         string
	process     *exec.Cmd
	seeded      bool
}

const serveStorageProbe = "startup check"

func serveStorageProbeReference() s3release.Reference {
	return s3release.Reference{TenantID: "fixture", ResourceID: "startup",
		SHA256: serveTestDigest([]byte(serveStorageProbe)), Size: len(serveStorageProbe)}
}

func startServeTestReleaseStorage(t *testing.T, ctx context.Context, ca []byte) *serveTestReleaseStorage {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "switchyard-objects-")
	if err != nil {
		t.Fatal(err)
	}
	storage := &serveTestReleaseStorage{dir: dir}
	t.Cleanup(func() {
		storage.stop()
		_ = os.RemoveAll(dir)
	})
	var key [36]byte
	rand.Read(key[:])
	storage.credentials.AccessKeyID = hex.EncodeToString(key[:12])
	storage.credentials.SecretAccessKey = hex.EncodeToString(key[12:])
	clear(key[:])
	storage.config = &releaseObjectsConfig{Endpoint: "https://127.0.0.1:9443", Region: "us-east-1", Bucket: "switchyard-large-fixture",
		CAPEM: string(ca), CredentialsFile: filepath.Join(dir, "credentials.json")}
	writeServeTestJSON(t, storage.config.CredentialsFile, storage.credentials)
	if err := os.Mkdir(filepath.Join(dir, "data"), 0700); err != nil {
		t.Fatal(err)
	}
	storage.start(t, ctx)
	return storage
}

func (s *serveTestReleaseStorage) start(t *testing.T, ctx context.Context) {
	t.Helper()
	sockets, err := os.MkdirTemp(s.dir, "sockets-")
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, "/tmp/seaweed", "mini", "-dir="+filepath.Join(s.dir, "data"),
		"-ip=127.0.0.1", "-ip.bind=127.0.0.1", "-grpc.localSocketDir="+sockets,
		"-master.volumeSizeLimitMB=128",
		"-bucket="+s.config.Bucket, "-s3.port.https=9443", "-s3.cert.file=/tmp/cert.pem", "-s3.key.file=/tmp/key.pem")
	command.Dir = s.dir
	command.Env = []string{"PATH=/bin:/usr/bin", "TMPDIR=" + sockets,
		"AWS_ACCESS_KEY_ID=" + s.credentials.AccessKeyID, "AWS_SECRET_ACCESS_KEY=" + s.credentials.SecretAccessKey}
	logPath := filepath.Join(sockets, "seaweed.log")
	log, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	command.Stdout, command.Stderr = log, log
	if err := command.Start(); err != nil {
		t.Fatalf("could not start the isolated S3 provider: %v", err)
	}
	s.process = command
	probe, err := openReleaseObjects(s.config)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.CloseIdleConnections()
	deadline := time.NewTimer(12 * time.Second)
	defer deadline.Stop()
	for {
		testCtx, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
		var err error
		if s.seeded {
			_, err = probe.Read(testCtx, serveStorageProbeReference())
		} else {
			err = probe.Stage(testCtx, serveStorageProbeReference(), []byte(serveStorageProbe))
		}
		cancel()
		if err == nil {
			s.seeded = true
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("isolated S3 startup was canceled")
		case <-deadline.C:
			if raw, err := os.ReadFile(logPath); err == nil {
				if len(raw) > 4096 {
					raw = raw[len(raw)-4096:]
				}
				filtered := strings.NewReplacer(s.credentials.AccessKeyID, "[redacted]", s.credentials.SecretAccessKey, "[redacted]").Replace(string(raw))
				t.Log(filtered)
			}
			t.Fatal("signed TLS S3 did not become ready")
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (s *serveTestReleaseStorage) pause(t *testing.T) {
	t.Helper()
	if err := s.process.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal("could not pause the isolated S3 provider")
	}
}

func (s *serveTestReleaseStorage) resume(t *testing.T) {
	t.Helper()
	if err := s.process.Process.Signal(syscall.SIGCONT); err != nil {
		t.Fatal("could not resume the isolated S3 provider")
	}
}

func (s *serveTestReleaseStorage) requireUnavailable(t *testing.T, ctx context.Context, paused bool) {
	t.Helper()
	probe, err := openReleaseObjects(s.config)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.CloseIdleConnections()
	testCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	if raw, err := probe.Read(testCtx, serveStorageProbeReference()); raw != nil || !errors.Is(err, s3release.ErrUnavailable) ||
		paused && testCtx.Err() != context.DeadlineExceeded {
		t.Fatalf("the S3 provider did not manifest the requested outage: %v", err)
	}
}

func (s *serveTestReleaseStorage) stop() {
	if s.process == nil {
		return
	}
	_ = s.process.Process.Kill()
	_ = s.process.Wait()
	s.process = nil
}

func serveScaleBlockInputs(t *testing.T, inputs domain.CompilationInputs, keepNative bool) domain.CompilationInputs {
	t.Helper()
	var ingress, nodes []map[string]any
	if keepNative {
		var inventory struct {
			Ingress []map[string]any `json:"ingress"`
		}
		var capabilities struct {
			Nodes []map[string]any `json:"nodes"`
		}
		if json.Unmarshal(inputs.Inventory.Content, &inventory) != nil || json.Unmarshal(inputs.Capabilities.Content, &capabilities) != nil ||
			len(inventory.Ingress) != 1 || len(capabilities.Nodes) != 1 {
			t.Fatal("expected one genuine native scope to retain in the large fixture")
		}
		ingress, nodes = inventory.Ingress, capabilities.Nodes
	}
	for node := len(nodes); node < 20; node++ {
		nodeID, namespace := fmt.Sprintf("router-%d", node), fmt.Sprintf("ns-%d", node)
		nodes = append(nodes, map[string]any{"nodeId": nodeID, "namespaceId": namespace, "platform": "linux", "nftVersion": "v1.1.7",
			"inetForward": true, "ownerTenant": inputs.TenantID, "leaseId": fmt.Sprintf("lease-%d", node), "table": "forward", "chain": "owned",
			"baseDigest": serveTestDigest([]byte(namespace))})
		count := (1000 - len(ingress)) / (20 - node)
		for role := 1; role <= count; role++ {
			ingress = append(ingress, map[string]any{"tenantId": inputs.TenantID, "subjectId": fmt.Sprintf("role-%d-%d", node, role),
				"nodeId": nodeID, "namespaceId": namespace, "interface": "lan", "sources": []string{
					fmt.Sprintf("198.18.%d.%d/32", node, role), fmt.Sprintf("2001:db8:%x::%x/128", node, role),
				}})
		}
	}
	inputs.Inventory.Content = []byte(testJSON(t, map[string]any{"schemaVersion": "switchyard.compile-inventory.v1", "complete": true, "ingress": ingress}))
	inputs.Inventory.Digest = serveTestDigest(inputs.Inventory.Content)
	inputs.Capabilities.Content = []byte(testJSON(t, map[string]any{"schemaVersion": "switchyard.compile-capabilities.v1", "nodes": nodes}))
	inputs.Capabilities.Digest = serveTestDigest(inputs.Capabilities.Content)
	return inputs
}

func serveTestLargeRelease(t *testing.T, ctx context.Context, dir string, config serveConfig, store *clientv3.Client,
	first, second *http.Client, storage *serveTestReleaseStorage, machineCertificate tls.Certificate,
) {
	t.Helper()
	const tenant = "tenant-a"
	const resource = "policy"
	const input = `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","defaultAction":{"kind":"block"},"rules":[],"addressGroups":[]}`
	inputs := serveScaleBlockInputs(t, serveCompilationInputs(tenant, 1, "v1.1.7", ""), false)
	registerServeCompilationInputs(t, ctx, dir, config, inputs)
	previewBody := []byte(testJSON(t, map[string]any{"tenantId": tenant, "resourceId": resource, "createIfAbsent": true,
		"candidate": base64.StdEncoding.EncodeToString([]byte(input))}))
	var preview v1.PreviewIntentResponse
	for _, client := range []*http.Client{first, second} {
		code, data := serveTestRequest(t, ctx, client, http.MethodPost, "/v1/intent:preview", previewBody, true)
		var parsed v1.PreviewIntentResponse
		if code != http.StatusOK || protojson.Unmarshal(data, &parsed) != nil || len(parsed.PlanHash) != 64 ||
			preview.PlanHash != "" && preview.PlanHash != parsed.PlanHash {
			t.Fatalf("large authenticated preview failed: status %d", code)
		}
		preview.PlanHash = parsed.PlanHash
	}
	testSubmit := []byte(testJSON(t, map[string]any{"tenantId": tenant, "resourceId": resource, "requestId": "scale-release", "idempotencyKey": "scale-release",
		"createIfAbsent": true, "intentJson": base64.StdEncoding.EncodeToString([]byte(input)), "planHash": preview.PlanHash}))
	discard := &discardReleaseResponse{base: first.Transport}
	dropped := &http.Client{Transport: discard, Jar: first.Jar, Timeout: first.Timeout}
	if _, _, err := serveTestExchange(ctx, dropped, http.MethodPost, "/v1/intent:submit", testSubmit, true); err == nil || !discard.seen {
		t.Fatal("failed to lose a successful formal release response")
	}
	var release v1.SubmitIntentResponse
	code, data := serveTestRequest(t, ctx, second, http.MethodPost, "/v1/intent:submit", testSubmit, true)
	if code != http.StatusOK || protojson.Unmarshal(data, &release) != nil || release.Revision != 1 || release.WorkId == "" {
		t.Fatalf("large release exact replay failed: status %d", code)
	}
	component := func(value string) string { return base64.RawURLEncoding.EncodeToString([]byte(value)) }
	workKey := config.ETCD.Root + "/tenants/" + component(tenant) + "/work/" + component(release.WorkId)
	var manifest struct {
		Artifact     []byte `json:"artifact"`
		PlanHash     string `json:"plan_hash"`
		ObjectDigest string `json:"object_digest"`
		ObjectSize   int    `json:"object_size"`
	}
	published, err := store.Txn(ctx).Then(clientv3.OpGet(workKey), clientv3.OpGet(workKey+"-release")).Commit()
	if err != nil || len(published.Responses) != 2 {
		t.Fatal("could not inspect durable large release")
	}
	workRows := published.Responses[0].GetResponseRange().Kvs
	releaseRows := published.Responses[1].GetResponseRange().Kvs
	if len(workRows) != 1 || len(releaseRows) != 1 || workRows[0].ModRevision != releaseRows[0].ModRevision ||
		len(releaseRows[0].Value) > 2048 || json.Unmarshal(releaseRows[0].Value, &manifest) != nil || manifest.Artifact != nil ||
		manifest.PlanHash != preview.PlanHash || manifest.ObjectSize <= 256<<10 || len(manifest.ObjectDigest) != 64 {
		t.Fatal("durable manifest failed the same-transaction Work or object shape contract")
	}
	query := "?tenantId=" + tenant + "&resourceId=" + resource
	workQuery := query + "&workId=" + release.WorkId
	artifactPath := "/v1/commit-work/artifact" + workQuery
	var firstRaw []byte
	checkArtifact := func(client *http.Client) {
		t.Helper()
		code, body := serveTestRequest(t, ctx, client, http.MethodGet, artifactPath, nil, false)
		var artifact v1.GetCommitWorkArtifactResponse
		if code != http.StatusOK || protojson.Unmarshal(body, &artifact) != nil ||
			artifact.WorkId != release.WorkId || artifact.PlanHash != preview.PlanHash || artifact.ArtifactDigest != manifest.ObjectDigest ||
			len(artifact.Artifact) != manifest.ObjectSize || serveTestDigest(artifact.Artifact) != manifest.ObjectDigest {
			t.Fatalf("formal endpoint lost the exact large artifact: status %d", code)
		}
		var plan struct {
			NativePlans []json.RawMessage `json:"nativePlans"`
		}
		if json.Unmarshal(artifact.Artifact, &plan) != nil || len(plan.NativePlans) != 20 {
			t.Fatal("stored compile artifact does not cover all twenty nodes")
		}
		if firstRaw != nil && !bytes.Equal(artifact.Artifact, firstRaw) {
			t.Fatal("replica returned different bytes for the same large publication")
		}
		firstRaw = artifact.Artifact
	}
	checkArtifact(first)
	checkArtifact(second)
	compileArgs := []string{"compile", "--tenant", tenant, "--compiler-version", "switchyard.linux-block.release.v1"}
	for _, input := range []struct {
		name, version string
		data          []byte
	}{
		{"intent", "resource-" + serveTestDigest([]byte(resource)) + ".1.1", []byte(input)},
		{"inventory", inputs.Inventory.Version, inputs.Inventory.Content},
		{"capabilities", inputs.Capabilities.Version, inputs.Capabilities.Content},
		{"rule-sources", inputs.Sources.Version, inputs.Sources.Content},
	} {
		filename := filepath.Join(dir, "large-"+input.name+".json")
		writeServeTestFile(t, filename, input.data)
		compileArgs = append(compileArgs, "--"+input.name, filename, "--"+input.name+"-version", input.version)
	}
	independent, err := exec.CommandContext(ctx, "/tmp/switchyard", compileArgs...).Output()
	if err != nil || !bytes.Equal(bytes.TrimSuffix(independent, []byte{'\n'}), firstRaw) {
		t.Fatalf("independent compilation did not reproduce the published large bytes: %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(storage.config.CAPEM)) {
		t.Fatal("could not configure fixture client trust")
	}
	connection, err := grpc.NewClient("passthrough:///"+config.GRPC.Work, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{machineCertificate},
	})))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	grpcWork := v1.NewWorkServiceClient(connection)
	grpcRequest := &v1.GetCommitWorkRequest{TenantId: tenant, ResourceId: resource, WorkId: release.WorkId}
	checkGRPC := func() {
		t.Helper()
		artifact, err := grpcWork.GetCommitWorkArtifact(ctx, grpcRequest)
		if err != nil || artifact.GetArtifactDigest() != manifest.ObjectDigest || !bytes.Equal(artifact.GetArtifact(), firstRaw) {
			t.Fatalf("formal mTLS downloaded different release bytes: %v", err)
		}
	}
	checkGRPC()
	if work, err := grpcWork.GetCommitWork(ctx, grpcRequest); work != nil || status.Code(err) != codes.PermissionDenied {
		t.Fatal("the machine's artifact grant implicitly allowed metadata")
	}
	if code, _ := serveTestRequest(t, ctx, second, http.MethodGet, "/v1/commit-work/artifact?tenantId=tenant-b&resourceId=policy&workId="+release.WorkId, nil, false); code != http.StatusForbidden {
		t.Fatalf("foreign artifact download returned %d", code)
	}
	listPath := "/v1/commit-works" + query
	checkList := func() {
		t.Helper()
		code, body := serveTestRequest(t, ctx, first, http.MethodGet, listPath, nil, false)
		var list v1.ListCommitWorkResponse
		if code != http.StatusOK || protojson.Unmarshal(body, &list) != nil || len(list.Items) != 1 || list.Items[0].WorkId != release.WorkId ||
			list.Items[0].ArtifactDigest != manifest.ObjectDigest {
			t.Fatalf("large published release list returned %d", code)
		}
	}
	checkList()
	t.Logf("both shipped HTTPS replicas published/replayed one release with %d exact S3 bytes, 20 native programs and 1000 roles", manifest.ObjectSize)
	storage.stop()
	if work, err := grpcWork.GetCommitWorkArtifact(ctx, grpcRequest); work != nil || status.Code(err) != codes.Unavailable {
		t.Fatalf("mTLS download used unavailable storage: %v", err)
	}
	for _, path := range []string{artifactPath, "/v1/commit-work" + workQuery, listPath} {
		if code, _ := serveTestRequest(t, ctx, second, http.MethodGet, path, nil, false); code != http.StatusServiceUnavailable {
			t.Fatalf("unavailable external bytes returned status %d", code)
		}
	}
	if code, _ := serveTestRequest(t, ctx, first, http.MethodPost, "/v1/intent:submit", testSubmit, true); code != http.StatusServiceUnavailable {
		t.Fatalf("same-key replay without verified object returned %d", code)
	}
	if code, _ := serveTestRequest(t, ctx, second, http.MethodGet, "/v1/current-intent"+query, nil, false); code != http.StatusOK {
		t.Fatalf("object loss affected immutable intent: %d", code)
	}
	storage.start(t, ctx)
	checkArtifact(first)
	checkGRPC()
	checkList()
	t.Log("real S3 process loss withheld artifact, work, list and replay; stored artifact and Work recovered unchanged after provider restart")
}

package etcd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.etcd.io/etcd/api/v3/etcdserverpb"
	clientv3 "go.etcd.io/etcd/client/v3"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// The opt-in integration fixture starts only the exact verified official
// binary, in a new temporary data directory. Its client listener is a private
// Unix socket; the unused single-member peer listener binds loopback port 0.
// The gRPC dialer ignores its target and only dials the new client socket.
// It cannot connect to default or environment-provided etcd endpoints.
func sandboxEtcd(t *testing.T, interceptors ...grpc.UnaryClientInterceptor) *clientv3.Client {
	t.Helper()
	binary := os.Getenv("SWITCHYARD_ETCD_TEST_BINARY")
	if binary == "" {
		t.Skip("set SWITCHYARD_ETCD_TEST_BINARY to the verified etcd v3.6.17 linux/amd64 binary for isolated integration")
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("test etcd binary path must be absolute")
	}
	// Keep the Unix socket path short regardless of the test name; Linux Unix
	// sockets have a small path-length limit. MkdirTemp creates a private 0700
	// directory and no endpoint is accepted from the environment.
	dir, err := os.MkdirTemp("", "swe-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	verifiedBinary, err := copyVerifiedEtcd(binary, dir)
	if err != nil {
		t.Fatal(err)
	}
	clientSocket := filepath.Join(dir, "client.sock")
	clientURL, peerURL := "unix://"+clientSocket, "http://127.0.0.1:0"
	cmd := exec.Command(verifiedBinary, "--name=isolated", "--data-dir="+filepath.Join(dir, "data"),
		"--listen-client-urls="+clientURL, "--advertise-client-urls=http://127.0.0.1:0",
		"--listen-peer-urls="+peerURL, "--initial-advertise-peer-urls="+peerURL,
		"--initial-cluster=isolated="+peerURL, "--initial-cluster-state=new", "--initial-cluster-token="+filepath.Base(dir), "--log-level=error")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	var logs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-done
	})
	// This target is never dialed as TCP; the only dial path is the fresh,
	// private socket created in this test's unique temporary directory.
	dialOptions := []grpc.DialOption{grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", clientSocket)
	})}
	if len(interceptors) != 0 {
		dialOptions = append(dialOptions, grpc.WithChainUnaryInterceptor(interceptors...))
	}
	client, err := clientv3.New(clientv3.Config{
		Endpoints: []string{"http://127.0.0.1:1"}, DialTimeout: 3 * time.Second,
		DialOptions: dialOptions,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case processErr := <-done:
			done <- processErr
			t.Fatalf("isolated etcd exited before becoming ready: %v; %s", processErr, logs.String())
		default:
		}
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		_, err = client.Get(ctx, "/switchyard-isolated/health")
		cancel()
		if err == nil {
			return client
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = cmd.Process.Kill()
	<-done
	// Prevent cleanup from waiting for the already-reaped process.
	done <- nil
	t.Fatalf("isolated etcd did not become ready: %v; %s", err, logs.String())
	return nil
}

func copyVerifiedEtcd(source, dir string) (string, error) {
	const maxEtcdBinarySize = 64 << 20
	file, err := openEtcdSource(source)
	if err != nil {
		return "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() > maxEtcdBinarySize {
		return "", errors.New("test etcd binary must be a regular file no larger than 64 MiB")
	}
	contents, err := io.ReadAll(io.LimitReader(file, maxEtcdBinarySize+1))
	if err != nil {
		return "", err
	}
	if len(contents) > maxEtcdBinarySize {
		return "", errors.New("test etcd binary exceeds 64 MiB")
	}
	sum := sha256.Sum256(contents)
	if hex.EncodeToString(sum[:]) != "b185e71ff67f3f35661fea57967bca11225b3e6268288fccae0cf5d23aecf8c8" {
		return "", errors.New("test etcd binary does not match verified official v3.6.17 linux/amd64 artifact")
	}
	path := filepath.Join(dir, "verified-etcd")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0700)
	if err != nil {
		return "", err
	}
	if err := f.Chmod(0700); err != nil {
		_ = f.Close()
		return "", err
	}
	_, writeErr := f.Write(contents)
	closeErr := f.Close()
	if writeErr != nil {
		return "", writeErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	return path, nil
}

// Open every component relative to an already opened directory. O_NOFOLLOW
// prevents source or parent symlinks even when path components are replaced
// concurrently; O_NONBLOCK prevents a substituted FIFO from blocking open.
// The exact bytes read through the resulting descriptor are size-bounded and
// hashed before a separate exclusive executable is created.
func openEtcdSource(source string) (*os.File, error) {
	if !filepath.IsAbs(source) {
		return nil, errors.New("test etcd binary path must be absolute")
	}
	components := strings.Split(strings.TrimPrefix(source, string(filepath.Separator)), string(filepath.Separator))
	for _, component := range components {
		if component == "" || component == "." || component == ".." {
			return nil, errors.New("test etcd binary path must contain only explicit components")
		}
	}
	fd, err := unix.Open(string(filepath.Separator), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	for i, component := range components {
		flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
		if i != len(components)-1 {
			flags |= unix.O_DIRECTORY
		}
		next, openErr := unix.Openat(fd, component, flags, 0)
		_ = unix.Close(fd)
		if openErr != nil {
			return nil, openErr
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), source), nil
}

func submitBounded(service *controller.CommitService, request controller.CommitRequest) (controller.CommitResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	return service.Submit(ctx, request)
}

type grantAuthorizer func(context.Context, string, string, string) (controller.CommitAuthorization, error)

func (f grantAuthorizer) AuthorizeCommit(ctx context.Context, actor, tenant, resource string) (controller.CommitAuthorization, error) {
	return f(ctx, actor, tenant, resource)
}

func seedGrant(t *testing.T, client *clientv3.Client, root, tenant string) controller.CommitAuthorization {
	t.Helper()
	fence := domain.AuthFence{TenantID: tenant, AuthorityEpoch: "epoch-1", Generation: 1, Phase: domain.AuthFenceActive,
		Snapshot: domain.AuthSnapshot{PGRevision: 1, StateDigest: strings.Repeat("a", 64), PolicyVersion: "p1", PolicyDigest: strings.Repeat("b", 64)}}
	request := controller.AtomicCommit{TenantID: tenant}
	keys := keysFor(root, request, 0, "unused")
	encoded, err := json.Marshal(fence)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	response, err := client.Txn(ctx).Then(clientv3.OpPut(keys.fence, string(encoded)), clientv3.OpPut(keys.epoch, fence.AuthorityEpoch)).Commit()
	if err != nil {
		t.Fatal(err)
	}
	revision := uint64(response.Header.Revision)
	return controller.CommitAuthorization{
		Fence: domain.ObservedAuthFence{Fence: fence, Revision: revision},
		Epoch: domain.TrustedAuthEpoch{TenantID: tenant, Epoch: fence.AuthorityEpoch, Revision: revision},
	}
}

func serviceFor(t *testing.T, store *Store, grants map[string]controller.CommitAuthorization) *controller.CommitService {
	t.Helper()
	auth := grantAuthorizer(func(_ context.Context, actor, tenant, resource string) (controller.CommitAuthorization, error) {
		grant, ok := grants[tenant]
		if !ok {
			return controller.CommitAuthorization{}, controller.ErrForbidden
		}
		grant.Decision = domain.AuthDecisionEvidence{TenantID: tenant, ActorID: actor, ResourceID: resource, Operation: controller.CommitIntentOperation,
			AuthorityEpoch: grant.Fence.Fence.AuthorityEpoch, Generation: grant.Fence.Fence.Generation, Snapshot: grant.Fence.Fence.Snapshot, Verified: true, Allowed: true}
		return grant, nil
	})
	service, err := controller.NewCommitService(store, auth)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func commitRequest(tenant, resource, key, content string) controller.CommitRequest {
	// Keep the label in an actual policy field so distinct contents remain
	// distinct valid intent bytes for the idempotency and CAS tests.
	encoded, err := json.Marshal(struct {
		SchemaVersion string `json:"schemaVersion"`
		TenantID      string `json:"tenantId"`
		DefaultAction struct {
			Kind   string `json:"kind"`
			Egress string `json:"egress"`
		} `json:"defaultAction"`
		Rules         []struct{} `json:"rules"`
		AddressGroups []struct{} `json:"addressGroups"`
	}{SchemaVersion: "switchyard.intent.v1", TenantID: tenant, DefaultAction: struct {
		Kind   string `json:"kind"`
		Egress string `json:"egress"`
	}{Kind: "route", Egress: content}, Rules: []struct{}{}, AddressGroups: []struct{}{}})
	if err != nil {
		panic(err) // This fixture contains only JSON-serializable values.
	}
	return controller.CommitRequest{TenantID: tenant, ResourceID: resource, ActorID: "actor", RequestID: "req", IdempotencyKey: key, Precondition: controller.CreateIfAbsent, Content: encoded}
}

func atomicRequest(request controller.CommitRequest, grant controller.CommitAuthorization) controller.AtomicCommit {
	r := controller.AtomicCommit{
		TenantID: request.TenantID, ResourceID: request.ResourceID, ActorID: request.ActorID,
		RequestID: request.RequestID, IdempotencyKey: request.IdempotencyKey,
		Precondition: request.Precondition, ExpectedRevision: request.ExpectedRevision,
		Content: append([]byte(nil), request.Content...),
		AuthorizationFence: domain.AuthFencePreconditions{TenantID: request.TenantID, AuthorityEpoch: grant.Epoch.Epoch,
			FenceRevision: grant.Fence.Revision, EpochRevision: grant.Epoch.Revision},
	}
	r.Digest = digestRequest(r)
	return r
}

// seedLegacyCommit recreates the exact prior immutable record shape in one
// isolated etcd transaction; it never uses a production endpoint.
func seedLegacyCommit(t *testing.T, ctx context.Context, client *clientv3.Client, root string, request controller.AtomicCommit) controller.CommitResult {
	t.Helper()
	workID := makeWorkID(request.TenantID, request.IdempotencyKey)
	result := controller.CommitResult{Revision: 1, WorkID: workID}
	keys := keysFor(root, request, 1, workID)
	contentHash := sha256.Sum256(request.Content)
	contentDigest := hex.EncodeToString(contentHash[:])
	requestDigest := hex.EncodeToString(request.Digest[:])
	values := []any{
		legacyIdempotencyRecord{RequestDigest: requestDigest, Result: result},
		versionRecord{TenantID: request.TenantID, ResourceID: request.ResourceID, Revision: 1, Content: request.Content, Digest: contentDigest},
		currentRecord{Revision: 1, Digest: contentDigest, WorkID: workID},
		workRecord{TenantID: request.TenantID, ResourceID: request.ResourceID, Revision: 1, WorkID: workID},
		auditRecord{TenantID: request.TenantID, ResourceID: request.ResourceID, ActorID: request.ActorID, RequestID: request.RequestID, RequestDigest: requestDigest, Revision: 1, WorkID: workID},
		identityRecord{TenantID: request.TenantID, ResourceID: request.ResourceID, FirstWorkID: workID},
	}
	keysToPut := []string{keys.idem, keys.version, keys.current, keys.work, keys.audit, keys.identity}
	ops := make([]clientv3.Op, 0, len(values))
	for i, value := range values {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		ops = append(ops, clientv3.OpPut(keysToPut[i], string(raw)))
	}
	response, err := client.Txn(ctx).If(authConditions(keys, request.AuthorizationFence)...).Then(ops...).Commit()
	if err != nil || !response.Succeeded {
		t.Fatalf("legacy fixture: %#v, %v", response, err)
	}
	return result
}

func TestCommitRequestIntentFixtureUsesExactTenantAndDistinctContents(t *testing.T) {
	for _, tenant := range []string{"a", "b"} {
		one := commitRequest(tenant, "p", "key", "first")
		two := commitRequest(tenant, "p", "key", "second")
		if bytes.Equal(one.Content, two.Content) {
			t.Fatal("different fixture inputs must produce different intent bytes")
		}
		sum := sha256.Sum256(one.Content)
		snapshot := domain.Snapshot{Kind: domain.SnapshotIntent, Version: "test", Digest: hex.EncodeToString(sum[:]), Content: one.Content}
		if _, err := compiler.AnalyzeIntentSnapshot(tenant, snapshot); err != nil {
			t.Fatalf("invalid fixture for tenant %q: %v", tenant, err)
		}
		if _, err := compiler.AnalyzeIntentSnapshot("other", snapshot); err == nil {
			t.Fatalf("fixture for tenant %q accepted as another tenant", tenant)
		}
	}
}

func TestProductionConstructorFailsClosed(t *testing.T) {
	if got, err := NewCommitStore(nil, ""); got != nil || !errors.Is(err, ErrIndependentEpochRequired) {
		t.Fatalf("production assembly must fail closed: %#v, %v", got, err)
	}
	if got, err := (&Store{}).CommitIntent(context.Background(), controller.AtomicCommit{}); got != (controller.CommitResult{}) || !errors.Is(err, ErrIndependentEpochRequired) {
		t.Fatalf("zero-value store must fail closed: %#v, %v", got, err)
	}
}

func TestInvalidEtcdBinaryNeverCopiedOrStarted(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad-etcd")
	if err := os.WriteFile(bad, []byte("not the verified binary"), 0700); err != nil {
		t.Fatal(err)
	}
	if path, err := copyVerifiedEtcd(bad, dir); err == nil || path != "" {
		t.Fatalf("unverified binary accepted: %q, %v", path, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "verified-etcd")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unverified executable should not be copied: %v", err)
	}
}

func TestEtcdBinarySourceRejectsLinksSpecialFilesAndOversize(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "regular")
	if err := os.WriteFile(regular, []byte("not verified"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(regular, link); err != nil {
		t.Fatal(err)
	}
	parentLink := filepath.Join(dir, "linked-parent")
	if err := os.Symlink(dir, parentLink); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	large := filepath.Join(dir, "sparse")
	f, err := os.OpenFile(large, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate((64 << 20) + 1); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		source string
	}{
		{"final symlink", link},
		{"parent symlink", filepath.Join(parentLink, "regular")},
		{"fifo without writer", fifo},
		{"sparse over size limit", large},
		{"directory", dir},
	} {
		t.Run(tc.name, func(t *testing.T) {
			finished := make(chan error, 1)
			go func() {
				path, err := copyVerifiedEtcd(tc.source, dir)
				if path != "" && err == nil {
					finished <- errors.New("unsafe source accepted")
					return
				}
				if err == nil {
					finished <- errors.New("unsafe source returned no error")
					return
				}
				finished <- nil
			}()
			select {
			case err := <-finished:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("opening or inspecting source blocked")
			}
			if _, err := os.Stat(filepath.Join(dir, "verified-etcd")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("rejected source produced an executable: %v", err)
			}
		})
	}
}

func TestVerifiedEtcdCopyIsPrivateAndExclusive(t *testing.T) {
	source := os.Getenv("SWITCHYARD_ETCD_TEST_BINARY")
	if source == "" {
		t.Skip("set SWITCHYARD_ETCD_TEST_BINARY to exercise the verified copy")
	}
	dir := t.TempDir()
	path, err := copyVerifiedEtcd(source, dir)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0700 {
		t.Fatalf("copy is not a private executable: %#v, %v", info, err)
	}
	sourceInfo, err := os.Stat(source)
	if err != nil || os.SameFile(info, sourceInfo) {
		t.Fatalf("copy must not alias source: %v", err)
	}
	if _, err := copyVerifiedEtcd(source, dir); err == nil {
		t.Fatal("existing destination must not be overwritten")
	}
}

func TestAuthorityRecordJSONRequiresExactUniqueNonNullFields(t *testing.T) {
	fence := domain.AuthFence{TenantID: "t", AuthorityEpoch: "epoch", Generation: 1, Phase: domain.AuthFenceActive,
		Snapshot: domain.AuthSnapshot{PGRevision: 1, StateDigest: strings.Repeat("a", 64), PolicyVersion: "p1", PolicyDigest: strings.Repeat("b", 64)}}
	validFence, err := json.Marshal(fence)
	if err != nil {
		t.Fatal(err)
	}
	current := `{"revision":1,"content_digest":"` + strings.Repeat("c", 64) + `","work_id":"work-` + strings.Repeat("e", 64) + `"}`
	idem := `{"schema_version":1,"resource_id":"p","request_digest":"` + strings.Repeat("d", 64) + `","result":{"Revision":1,"WorkID":"w"}}`
	tests := []struct {
		name   string
		raw    string
		target any
	}{
		{"fence duplicate phase", strings.Replace(string(validFence), `"Phase":"active"`, `"Phase":"active","Phase":"transition"`, 1), &domain.AuthFence{}},
		{"fence case alias", strings.Replace(string(validFence), `"TenantID"`, `"tenantid"`, 1), &domain.AuthFence{}},
		{"fence null phase", strings.Replace(string(validFence), `"Phase":"active"`, `"Phase":null`, 1), &domain.AuthFence{}},
		{"nested duplicate", strings.Replace(string(validFence), `"PolicyVersion":"p1"`, `"PolicyVersion":"p1","PolicyVersion":"p2"`, 1), &domain.AuthFence{}},
		{"current duplicate", strings.Replace(current, `"revision":1`, `"revision":1,"revision":2`, 1), &currentRecord{}},
		{"current case alias", strings.Replace(current, `"revision"`, `"Revision"`, 1), &currentRecord{}},
		{"current missing", `{"revision":1}`, &currentRecord{}},
		{"current null", strings.Replace(current, `"revision":1`, `"revision":null`, 1), &currentRecord{}},
		{"idempotency duplicate nested", strings.Replace(idem, `"WorkID":"w"`, `"WorkID":"w","WorkID":"other"`, 1), &idempotencyRecord{}},
		{"idempotency case alias", strings.Replace(idem, `"WorkID"`, `"workid"`, 1), &idempotencyRecord{}},
		{"idempotency null result", strings.Replace(idem, `{"Revision":1,"WorkID":"w"}`, `null`, 1), &idempotencyRecord{}},
		{"trailing object", current + current, &currentRecord{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := decode([]byte(tt.raw), tt.target); err == nil {
				t.Fatal("malformed authority record was accepted")
			}
		})
	}
	for _, tc := range []struct {
		raw    []byte
		target any
	}{
		{validFence, &domain.AuthFence{}}, {[]byte(current), &currentRecord{}}, {[]byte(idem), &idempotencyRecord{}},
	} {
		if err := decode(tc.raw, tc.target); err != nil {
			t.Fatalf("valid canonical record rejected: %v", err)
		}
	}
}

func TestAuthorityRecordJSONAllowsOmittedZeroContinuation(t *testing.T) {
	type record struct {
		Fence uint64                     `json:"fence"`
		PF    domain.PFRouteContinuation `json:"pfContinuation,omitzero"`
	}
	legacy := record{Fence: 1}
	next := record{Fence: 2, PF: domain.PFRouteContinuation{
		InputGeneration: 2, PlanHash: strings.Repeat("a", 64), RetainedMeshDigest: strings.Repeat("b", 64),
		LocalRelease: domain.RouteStageRelease{ResourceID: "local-policy", WorkID: "work-" + strings.Repeat("c", 64), Revision: 1,
			InputGeneration: 2, PlanHash: strings.Repeat("d", 64), ArtifactDigest: strings.Repeat("e", 64)},
	}}
	for _, want := range []record{legacy, next} {
		raw, err := json.Marshal(want)
		var got record
		if err != nil || decode(raw, &got) != nil || got != want {
			t.Fatalf("canonical authority record rejected: %s", raw)
		}
	}
	for _, raw := range []string{
		`{"fence":2,"pfContinuation":null}`,
		`{"fence":2,"pfContinuation":{} }`,
		`{"fence":2,"pfContinuation":{"inputGeneration":2,"inputGeneration":3} }`,
	} {
		if err := decode([]byte(raw), new(record)); err == nil {
			t.Fatalf("invalid continuation was decoded: %s", raw)
		}
	}
}

func TestAuthorityRecordJSONRejectsInvalidUnicode(t *testing.T) {
	fence := domain.AuthFence{TenantID: "t", AuthorityEpoch: "epoch", Generation: 1, Phase: domain.AuthFenceActive,
		Snapshot: domain.AuthSnapshot{PGRevision: 1, StateDigest: strings.Repeat("a", 64), PolicyVersion: "p1", PolicyDigest: strings.Repeat("b", 64)}}
	validFence, err := json.Marshal(fence)
	if err != nil {
		t.Fatal(err)
	}
	current := `{"revision":1,"content_digest":"` + strings.Repeat("c", 64) + `","work_id":"work-` + strings.Repeat("e", 64) + `"}`
	idem := `{"schema_version":1,"resource_id":"p","request_digest":"` + strings.Repeat("d", 64) + `","result":{"Revision":1,"WorkID":"w"}}`
	invalidByte := string([]byte{0xff})
	for _, tc := range []struct {
		name   string
		raw    string
		target any
	}{
		{"fence invalid UTF-8", strings.Replace(string(validFence), `"TenantID":"t"`, `"TenantID":"`+invalidByte+`"`, 1), &domain.AuthFence{}},
		{"fence lone high surrogate", strings.Replace(string(validFence), `"TenantID":"t"`, `"TenantID":"\ud800"`, 1), &domain.AuthFence{}},
		{"fence mismatched surrogate", strings.Replace(string(validFence), `"TenantID":"t"`, `"TenantID":"\ud800\u0061"`, 1), &domain.AuthFence{}},
		{"current invalid UTF-8", strings.Replace(current, `"content_digest":"`, `"content_digest":"`+invalidByte, 1), &currentRecord{}},
		{"current lone low surrogate", strings.Replace(current, `"content_digest":"`, `"content_digest":"\udfff`, 1), &currentRecord{}},
		{"idempotency invalid UTF-8", strings.Replace(idem, `"WorkID":"w"`, `"WorkID":"`+invalidByte+`"`, 1), &idempotencyRecord{}},
		{"idempotency lone high surrogate", strings.Replace(idem, `"WorkID":"w"`, `"WorkID":"\ud800"`, 1), &idempotencyRecord{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := decode([]byte(tc.raw), tc.target); err == nil {
				t.Fatal("malformed Unicode was accepted")
			}
		})
	}
	for _, work := range []string{`\ud83d\ude00`, `\\ud800`, "有效"} {
		value := strings.Replace(idem, `"WorkID":"w"`, `"WorkID":"`+work+`"`, 1)
		if err := decode([]byte(value), &idempotencyRecord{}); err != nil {
			t.Fatalf("valid Unicode %q rejected: %v", work, err)
		}
	}
}

func TestCommitRequestRejectsInvalidUTF8BeforeAuthorityAccess(t *testing.T) {
	valid := controller.AtomicCommit{TenantID: "t", ResourceID: "r", ActorID: "a", RequestID: "request", IdempotencyKey: "key", Precondition: controller.CreateIfAbsent, Content: []byte("intent"),
		AuthorizationFence: domain.AuthFencePreconditions{TenantID: "t", AuthorityEpoch: "epoch", FenceRevision: 1, EpochRevision: 1}}
	if err := validateRequest(valid); err != nil {
		t.Fatal(err)
	}
	bad := string([]byte{0xff})
	for name, mutate := range map[string]func(*controller.AtomicCommit){
		"tenant":      func(r *controller.AtomicCommit) { r.TenantID = bad },
		"resource":    func(r *controller.AtomicCommit) { r.ResourceID = bad },
		"actor":       func(r *controller.AtomicCommit) { r.ActorID = bad },
		"request":     func(r *controller.AtomicCommit) { r.RequestID = bad },
		"idempotency": func(r *controller.AtomicCommit) { r.IdempotencyKey = bad },
		"epoch":       func(r *controller.AtomicCommit) { r.AuthorizationFence.AuthorityEpoch = bad },
	} {
		t.Run(name, func(t *testing.T) {
			r := valid
			mutate(&r)
			if err := validateRequest(r); !errors.Is(err, controller.ErrInvalidRequest) {
				t.Fatalf("invalid UTF-8 was not rejected: %v", err)
			}
		})
	}
}

func TestIsolatedEtcdAtomicCommitAndIdempotency(t *testing.T) {
	client := sandboxEtcd(t)
	root := "/switchyard-test-v1"
	store := &Store{client: client, root: root}
	grantA := seedGrant(t, client, root, "a")
	grantB := seedGrant(t, client, root, "b")
	s := serviceFor(t, store, map[string]controller.CommitAuthorization{"a": grantA, "b": grantB})
	const workers = 20
	results := make(chan controller.CommitResult, workers)
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := submitBounded(s, commitRequest("a", "policy", "same", "intent"))
			results <- got
			errs <- err
		}()
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("same key retry: %v", err)
		}
	}
	var first controller.CommitResult
	for result := range results {
		if first.Revision == 0 {
			first = result
		}
		if first != result || result.Revision != 1 || result.WorkID == "" {
			t.Fatalf("inconsistent result: %#v vs %#v", result, first)
		}
	}
	if _, err := submitBounded(s, commitRequest("a", "policy", "same", "different")); !errors.Is(err, controller.ErrIdempotencyConflict) {
		t.Fatalf("same key different digest: %v", err)
	}
	if _, err := submitBounded(s, commitRequest("a", "policy", "new", "intent")); !errors.Is(err, controller.ErrRevisionConflict) {
		t.Fatalf("create existing: %v", err)
	}
	other, err := submitBounded(s, commitRequest("b", "policy", "same", "intent"))
	if err != nil || other.Revision != 1 || other.WorkID == first.WorkID {
		t.Fatalf("tenant separation: %#v, %v", other, err)
	}
	r := controller.AtomicCommit{TenantID: "a", ResourceID: "policy", IdempotencyKey: "same"}
	keys := keysFor(root, r, 1, first.WorkID)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	response, err := client.Txn(ctx).Then(clientv3.OpGet(keys.current), clientv3.OpGet(keys.version), clientv3.OpGet(keys.idem), clientv3.OpGet(keys.work), clientv3.OpGet(keys.audit)).Commit()
	if err != nil {
		t.Fatal(err)
	}
	reads, err := transactionReads(response.Responses, 5)
	if err != nil {
		t.Fatal(err)
	}
	for _, kv := range reads {
		if kv == nil || kv.ModRevision != reads[0].ModRevision {
			t.Fatalf("commit records not created in same transaction: %#v", reads)
		}
	}
	var stored versionRecord
	if err := decode(reads[1].Value, &stored); err != nil || stored.TenantID != "a" || stored.ResourceID != "policy" || !bytes.Equal(stored.Content, commitRequest("a", "policy", "same", "intent").Content) {
		t.Fatalf("stored intent: %#v, %v", stored, err)
	}
}

func TestIsolatedEtcdLookupReplaysOldSchemaAndFailsClosedOnRevocation(t *testing.T) {
	client := sandboxEtcd(t)
	root := "/old-schema"
	store := &Store{client: client, root: root}
	grant := seedGrant(t, client, root, "a")
	s := serviceFor(t, store, map[string]controller.CommitAuthorization{"a": grant})
	request := commitRequest("a", "old", "old-key", "old")
	// Emulate a version stored before the current analyzer existed.
	request.Content = []byte(`{"schemaVersion":"historical-v0","tenantId":"a"}`)
	atomic := atomicRequest(request, grant)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if got, found, err := store.LookupReplay(ctx, atomic); err != nil || found || got != (controller.CommitResult{}) {
		t.Fatalf("fresh key lookup: %#v, %v, %v", got, found, err)
	}
	if got, err := s.Submit(ctx, request); !errors.Is(err, controller.ErrInvalidRequest) || got != (controller.CommitResult{}) {
		t.Fatalf("new historical schema should be rejected: %#v, %v", got, err)
	}
	want := seedLegacyCommit(t, ctx, client, root, atomic)
	got, found, err := store.LookupReplay(ctx, atomic)
	if err != nil || !found || got != want {
		t.Fatalf("historical replay lookup: %#v, %v, %v; want %#v", got, found, err, want)
	}
	if got, err := s.Submit(ctx, request); err != nil || got != want {
		t.Fatalf("service rejected already committed historical schema: %#v, %v", got, err)
	}
	changed := request
	changed.Content = []byte(`{"schemaVersion":"different-historical-v0","tenantId":"a"}`)
	if got, found, err := store.LookupReplay(ctx, atomicRequest(changed, grant)); !errors.Is(err, controller.ErrIdempotencyConflict) || found || got != (controller.CommitResult{}) {
		t.Fatalf("changed historical bytes must conflict: %#v, %v, %v", got, found, err)
	}
	if got, err := s.Submit(ctx, changed); !errors.Is(err, controller.ErrIdempotencyConflict) || got != (controller.CommitResult{}) {
		t.Fatalf("changed historical bytes must conflict before schema check: %#v, %v", got, err)
	}
	keys := keysFor(root, atomic, 0, "unused")
	if _, err := client.Put(ctx, keys.epoch, "revoked-epoch"); err != nil {
		t.Fatal(err)
	}
	if got, found, err := store.LookupReplay(ctx, atomic); !errors.Is(err, controller.ErrAuthorizationChanged) || found || got != (controller.CommitResult{}) {
		t.Fatalf("stale authorization leaked historical result: %#v, %v, %v", got, found, err)
	}
}

func TestIsolatedEtcdCrossResourceKeyConflictAfterValidatingOriginalHistory(t *testing.T) {
	client := sandboxEtcd(t)
	for _, targetExists := range []bool{false, true} {
		t.Run(fmt.Sprintf("target-exists-%t", targetExists), func(t *testing.T) {
			root := fmt.Sprintf("/cross-resource-%t", targetExists)
			store := &Store{client: client, root: root}
			grant := seedGrant(t, client, root, "a")
			s := serviceFor(t, store, map[string]controller.CommitAuthorization{"a": grant})
			original := commitRequest("a", "original", "shared", "original")
			if _, err := submitBounded(s, original); err != nil {
				t.Fatal(err)
			}
			if targetExists {
				if _, err := submitBounded(s, commitRequest("a", "target", "own-key", "target")); err != nil {
					t.Fatal(err)
				}
			}
			target := commitRequest("a", "target", "shared", "target")
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			if got, found, err := store.LookupReplay(ctx, atomicRequest(target, grant)); !errors.Is(err, controller.ErrIdempotencyConflict) || found || got != (controller.CommitResult{}) {
				t.Fatalf("cross-resource lookup must reveal only conflict: %#v, %v, %v", got, found, err)
			}
			if got, err := s.Submit(ctx, target); !errors.Is(err, controller.ErrIdempotencyConflict) || got != (controller.CommitResult{}) {
				t.Fatalf("cross-resource submit must reveal only conflict: %#v, %v", got, err)
			}
			deniedAuth := grantAuthorizer(func(context.Context, string, string, string) (controller.CommitAuthorization, error) {
				return controller.CommitAuthorization{}, controller.ErrForbidden
			})
			denied, err := controller.NewCommitService(store, deniedAuth)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := denied.Submit(ctx, target); !errors.Is(err, controller.ErrForbidden) || got != (controller.CommitResult{}) {
				t.Fatalf("unauthorized conflict leaked result: %#v, %v", got, err)
			}
		})
	}
}

func TestIsolatedEtcdLegacyCrossResourceConflictAndMissingEvidence(t *testing.T) {
	client := sandboxEtcd(t)
	for _, targetExists := range []bool{false, true} {
		t.Run(fmt.Sprintf("target-exists-%t", targetExists), func(t *testing.T) {
			root := fmt.Sprintf("/legacy-cross-%t", targetExists)
			store := &Store{client: client, root: root}
			grant := seedGrant(t, client, root, "a")
			s := serviceFor(t, store, map[string]controller.CommitAuthorization{"a": grant})
			original := commitRequest("a", "original", "shared", "original")
			atomicOriginal := atomicRequest(original, grant)
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			legacy := seedLegacyCommit(t, ctx, client, root, atomicOriginal)
			if targetExists {
				if _, err := s.Submit(ctx, commitRequest("a", "target", "own", "target")); err != nil {
					t.Fatal(err)
				}
			}
			target := atomicRequest(commitRequest("a", "target", "shared", "other"), grant)
			if got, found, err := store.LookupReplay(ctx, target); !errors.Is(err, controller.ErrIdempotencyConflict) || found || got != (controller.CommitResult{}) {
				t.Fatalf("legacy cross-resource conflict: %#v, %v, %v", got, found, err)
			}
			keys := keysFor(root, atomicOriginal, 1, legacy.WorkID)
			if _, err := client.Delete(ctx, keys.work); err != nil {
				t.Fatal(err)
			}
			if got, found, err := store.LookupReplay(ctx, target); !errors.Is(err, controller.ErrOutcomeUnknown) || found || got != (controller.CommitResult{}) {
				t.Fatalf("legacy missing work must be unknown, not conflict: %#v, %v, %v", got, found, err)
			}
		})
	}
}

func TestIsolatedEtcdLookupMissThenConcurrentCommitAndFenceChange(t *testing.T) {
	client := sandboxEtcd(t)
	for _, different := range []bool{false, true} {
		t.Run(fmt.Sprintf("different-%t", different), func(t *testing.T) {
			root := fmt.Sprintf("/lookup-race-%t", different)
			store := &Store{client: client, root: root}
			grant := seedGrant(t, client, root, "a")
			s := serviceFor(t, store, map[string]controller.CommitAuthorization{"a": grant})
			request := commitRequest("a", "p", "same", "one")
			atomic := atomicRequest(request, grant)
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			if got, found, err := store.LookupReplay(ctx, atomic); err != nil || found || got != (controller.CommitResult{}) {
				t.Fatalf("lookup miss: %#v, %v, %v", got, found, err)
			}
			competing := request
			if different {
				competing = commitRequest("a", "p", "same", "two")
			}
			winner, err := s.Submit(ctx, competing)
			if err != nil {
				t.Fatal(err)
			}
			got, err := store.CommitIntent(ctx, atomic)
			if different {
				if !errors.Is(err, controller.ErrIdempotencyConflict) || got != (controller.CommitResult{}) {
					t.Fatalf("different winner: %#v, %v", got, err)
				}
			} else if err != nil || got != winner {
				t.Fatalf("identical winner: %#v, %v; want %#v", got, err, winner)
			}
			keys := keysFor(root, atomic, 0, "unused")
			versions, err := client.Get(ctx, keys.history, clientv3.WithPrefix())
			if err != nil || len(versions.Kvs) != 1 {
				t.Fatalf("lookup race created extra versions: %#v, %v", versions, err)
			}
		})
	}
	t.Run("cross resource wins after miss", func(t *testing.T) {
		root := "/lookup-cross-resource-race"
		store := &Store{client: client, root: root}
		grant := seedGrant(t, client, root, "a")
		s := serviceFor(t, store, map[string]controller.CommitAuthorization{"a": grant})
		request := atomicRequest(commitRequest("a", "target", "key", "target"), grant)
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		if got, found, err := store.LookupReplay(ctx, request); err != nil || found || got != (controller.CommitResult{}) {
			t.Fatalf("lookup miss: %#v, %v, %v", got, found, err)
		}
		if _, err := s.Submit(ctx, commitRequest("a", "original", "key", "original")); err != nil {
			t.Fatal(err)
		}
		if got, err := store.CommitIntent(ctx, request); !errors.Is(err, controller.ErrIdempotencyConflict) || got != (controller.CommitResult{}) {
			t.Fatalf("cross-resource race leaked or wrote: %#v, %v", got, err)
		}
		targetKeys := keysFor(root, request, 0, "unused")
		versions, err := client.Get(ctx, targetKeys.history, clientv3.WithPrefix())
		if err != nil || len(versions.Kvs) != 0 {
			t.Fatalf("cross-resource race wrote target version: %#v, %v", versions, err)
		}
	})
	t.Run("fence revoked after miss", func(t *testing.T) {
		root := "/lookup-revoked"
		store := &Store{client: client, root: root}
		grant := seedGrant(t, client, root, "a")
		request := atomicRequest(commitRequest("a", "p", "key", "content"), grant)
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		if _, found, err := store.LookupReplay(ctx, request); err != nil || found {
			t.Fatalf("lookup miss: %v, %v", found, err)
		}
		keys := keysFor(root, request, 0, "unused")
		if _, err := client.Put(ctx, keys.epoch, "revoked"); err != nil {
			t.Fatal(err)
		}
		if got, err := store.CommitIntent(ctx, request); !errors.Is(err, controller.ErrAuthorizationChanged) || got != (controller.CommitResult{}) {
			t.Fatalf("revoked fence permitted commit: %#v, %v", got, err)
		}
		if got, found, err := store.LookupReplay(ctx, request); !errors.Is(err, controller.ErrAuthorizationChanged) || found || got != (controller.CommitResult{}) {
			t.Fatalf("revoked fence permitted lookup: %#v, %v, %v", got, found, err)
		}
		versions, err := client.Get(ctx, keys.history, clientv3.WithPrefix())
		if err != nil || len(versions.Kvs) != 0 {
			t.Fatalf("revoked commit wrote versions: %#v, %v", versions, err)
		}
	})
}

func TestIsolatedEtcdLookupPinsIdempotencyDuringRevocationOrRewrite(t *testing.T) {
	var armed atomic.Bool
	var seen chan struct{}
	var resume chan struct{}
	intercept := func(ctx context.Context, method string, request, reply any, connection *grpc.ClientConn, invoke grpc.UnaryInvoker, options ...grpc.CallOption) error {
		err := invoke(ctx, method, request, reply, connection, options...)
		if err != nil || method != "/etcdserverpb.KV/Txn" {
			return err
		}
		txnRequest, requestOK := request.(*etcdserverpb.TxnRequest)
		txnResponse, responseOK := reply.(*etcdserverpb.TxnResponse)
		if requestOK && responseOK && len(txnRequest.Success) == 3 && txnRequest.Success[0].GetRequestRange() != nil &&
			strings.HasSuffix(string(txnRequest.Success[0].GetRequestRange().Key), "/auth/fence") && txnResponse.Succeeded && armed.CompareAndSwap(true, false) {
			seen <- struct{}{}
			select {
			case <-resume:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}
	client := sandboxEtcd(t, intercept)
	for _, mode := range []string{"recreate", "rewrite", "revoke"} {
		t.Run(mode, func(t *testing.T) {
			seen = make(chan struct{}, 1)
			resume = make(chan struct{})
			root := "/lookup-pin-" + mode
			store := &Store{client: client, root: root}
			grant := seedGrant(t, client, root, "a")
			s := serviceFor(t, store, map[string]controller.CommitAuthorization{"a": grant})
			request := commitRequest("a", "p", "key", "intent")
			if _, err := submitBounded(s, request); err != nil {
				t.Fatal(err)
			}
			atomicRequest := atomicRequest(request, grant)
			keys := keysFor(root, atomicRequest, 0, "unused")
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			existing, err := client.Get(ctx, keys.idem)
			if err != nil || len(existing.Kvs) != 1 {
				t.Fatalf("read idempotency: %#v, %v", existing, err)
			}
			result := make(chan error, 1)
			armed.Store(true)
			go func() {
				got, found, err := store.LookupReplay(ctx, atomicRequest)
				if got != (controller.CommitResult{}) || found {
					result <- fmt.Errorf("lookup exposed result: %#v, %v", got, found)
					return
				}
				result <- err
			}()
			select {
			case <-seen:
			case <-time.After(5 * time.Second):
				close(resume)
				t.Fatal("lookup first read was not reached")
			}
			if mode == "recreate" {
				if _, err := client.Delete(ctx, keys.idem); err != nil {
					close(resume)
					t.Fatal(err)
				}
			}
			key, value := keys.idem, string(existing.Kvs[0].Value)
			if mode == "revoke" {
				key, value = keys.epoch, "revoked"
			}
			if _, err := client.Put(ctx, key, value); err != nil {
				close(resume)
				t.Fatal(err)
			}
			close(resume)
			want := controller.ErrOutcomeUnknown
			if mode == "revoke" {
				want = controller.ErrAuthorizationChanged
			}
			if err := <-result; !errors.Is(err, want) {
				t.Fatalf("changed record/fence must return %v: %v", want, err)
			}
		})
	}
}

func TestIsolatedEtcdConcurrentCASAndRevocation(t *testing.T) {
	client := sandboxEtcd(t)
	root := "/switchyard-test-v1"
	store := &Store{client: client, root: root}
	grant := seedGrant(t, client, root, "a")
	s := serviceFor(t, store, map[string]controller.CommitAuthorization{"a": grant})
	if _, err := submitBounded(s, commitRequest("a", "p", "create", "v1")); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, key := range []string{"update-a", "update-b"} {
		wg.Add(1)
		go func(key string) {
			defer wg.Done()
			r := commitRequest("a", "p", key, key)
			r.Precondition, r.ExpectedRevision = controller.UpdateRevision, 1
			_, err := submitBounded(s, r)
			errs <- err
		}(key)
	}
	wg.Wait()
	close(errs)
	success, conflicts := 0, 0
	for err := range errs {
		if err == nil {
			success++
		} else if errors.Is(err, controller.ErrRevisionConflict) {
			conflicts++
		} else {
			t.Fatalf("unexpected concurrent outcome: %v", err)
		}
	}
	if success != 1 || conflicts != 1 {
		t.Fatalf("success=%d conflicts=%d", success, conflicts)
	}
	replayed, err := submitBounded(s, commitRequest("a", "p", "create", "v1"))
	if err != nil || replayed.Revision != 1 || replayed.WorkID != makeWorkID("a", "create") {
		t.Fatalf("historical replay after update: %#v, %v", replayed, err)
	}
	keys := keysFor(root, controller.AtomicCommit{TenantID: "a"}, 0, "unused")
	closed := grant.Fence.Fence
	closed.Phase = domain.AuthFenceTransition
	value, err := json.Marshal(closed)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := client.Put(ctx, keys.fence, string(value)); err != nil {
		t.Fatal(err)
	}
	for _, r := range []controller.CommitRequest{commitRequest("a", "p", "create", "v1"), commitRequest("a", "new", "new", "new")} {
		if got, err := s.Submit(ctx, r); !errors.Is(err, controller.ErrAuthorizationChanged) || got != (controller.CommitResult{}) {
			t.Fatalf("stale authorization returned write or replay: %#v, %v", got, err)
		}
	}
}

func TestIsolatedEtcdLostCommitResponseDoesNotDuplicate(t *testing.T) {
	const root = "/switchyard-test-v1"
	request := commitRequest("a", "policy", "retry", "intent")
	keys := keysFor(root, atomicRequest(request, controller.CommitAuthorization{}), 1, makeWorkID("a", "retry"))
	var drop atomic.Bool
	intercept := func(ctx context.Context, method string, request, reply any, connection *grpc.ClientConn, invoke grpc.UnaryInvoker, options ...grpc.CallOption) error {
		err := invoke(ctx, method, request, reply, connection, options...)
		if err != nil || method != "/etcdserverpb.KV/Txn" {
			return err
		}
		txnRequest, requestOK := request.(*etcdserverpb.TxnRequest)
		txnResponse, responseOK := reply.(*etcdserverpb.TxnResponse)
		if requestOK && responseOK && txnResponse.Succeeded {
			for _, op := range txnRequest.Success {
				if put := op.GetRequestPut(); put != nil && string(put.Key) == keys.idem && drop.CompareAndSwap(true, false) {
					return status.Error(codes.Unavailable, "test dropped committed response")
				}
			}
		}
		return nil
	}
	client := sandboxEtcd(t, intercept)
	store := &Store{client: client, root: root}
	grant := seedGrant(t, client, root, "a")
	s := serviceFor(t, store, map[string]controller.CommitAuthorization{"a": grant})
	drop.Store(true)
	got, err := submitBounded(s, request)
	if !errors.Is(err, controller.ErrOutcomeUnknown) || got != (controller.CommitResult{}) || drop.Load() {
		t.Fatalf("lost response should be unknown after committed transaction: %#v, %v", got, err)
	}
	retry, err := submitBounded(s, request)
	if err != nil || retry.Revision != 1 || retry.WorkID == "" {
		t.Fatalf("same-key retry: %#v, %v", retry, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	response, err := client.Get(ctx, root+"/tenants/"+component("a")+"/resources/"+component("policy")+"/versions/", clientv3.WithPrefix())
	if err != nil || len(response.Kvs) != 1 {
		t.Fatalf("retry created duplicate versions: %v, %v", response, err)
	}
}

func TestIsolatedEtcdUnknownAndOverflowNeverReportSuccess(t *testing.T) {
	client := sandboxEtcd(t)
	root := "/switchyard-test-v1"
	store := &Store{client: client, root: root}
	grant := seedGrant(t, client, root, "a")
	first := serviceFor(t, store, map[string]controller.CommitAuthorization{"a": grant})
	if _, err := submitBounded(first, commitRequest("a", "p", "first", "initial")); err != nil {
		t.Fatal(err)
	}
	request := controller.AtomicCommit{TenantID: "a", ResourceID: "p", ActorID: "actor", RequestID: "req", IdempotencyKey: "update", Precondition: controller.UpdateRevision, ExpectedRevision: math.MaxUint64, Content: []byte("intent"), AuthorizationFence: domain.AuthFencePreconditions{TenantID: "a", AuthorityEpoch: "epoch-1", FenceRevision: grant.Fence.Revision, EpochRevision: grant.Epoch.Revision}}
	request.Digest = digestRequest(request)
	previousWork := makeWorkID("a", "past")
	keys := keysFor(root, request, math.MaxUint64, previousWork)
	content := []byte("prior")
	contentHash := sha256.Sum256(content)
	contentDigest := hex.EncodeToString(contentHash[:])
	values := []any{
		currentRecord{Revision: math.MaxUint64, Digest: contentDigest, WorkID: previousWork},
		versionRecord{TenantID: "a", ResourceID: "p", Revision: math.MaxUint64, Content: content, Digest: contentDigest},
		workRecord{TenantID: "a", ResourceID: "p", Revision: math.MaxUint64, WorkID: previousWork},
		auditRecord{TenantID: "a", ResourceID: "p", Revision: math.MaxUint64, WorkID: previousWork, ActorID: "actor", RequestID: "req", RequestDigest: strings.Repeat("a", 64)},
	}
	encoded := make([]string, len(values))
	for i, value := range values {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		encoded[i] = string(data)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := client.Txn(ctx).Then(clientv3.OpPut(keys.current, encoded[0]), clientv3.OpPut(keys.version, encoded[1]), clientv3.OpPut(keys.work, encoded[2]), clientv3.OpPut(keys.audit, encoded[3])).Commit(); err != nil {
		t.Fatal(err)
	}
	if got, err := store.CommitIntent(ctx, request); !errors.Is(err, controller.ErrInvalidRequest) || got != (controller.CommitResult{}) {
		t.Fatalf("overflow should fail without success: %#v, %v", got, err)
	}
	got, err := client.Get(ctx, keys.idem)
	if err != nil || len(got.Kvs) != 0 {
		t.Fatalf("overflow wrote idempotency state: %#v, %v", got, err)
	}
	canceled, stop := context.WithCancel(context.Background())
	stop()
	if got, err := store.CommitIntent(canceled, request); !errors.Is(err, controller.ErrOutcomeUnknown) || got != (controller.CommitResult{}) {
		t.Fatalf("canceled authority read is unknown: %#v, %v", got, err)
	}
}

func TestIsolatedEtcdCorruptAuthorityRecordsFailClosed(t *testing.T) {
	client := sandboxEtcd(t)
	for _, tt := range []struct {
		name   string
		mutate func(context.Context, *clientv3.Client, commitKeys, controller.CommitResult) error
	}{
		{"missing version", func(ctx context.Context, c *clientv3.Client, k commitKeys, _ controller.CommitResult) error {
			_, err := c.Delete(ctx, k.version)
			return err
		}},
		{"rewritten work", func(ctx context.Context, c *clientv3.Client, k commitKeys, _ controller.CommitResult) error {
			_, err := c.Put(ctx, k.work, `{"unexpected":true}`)
			return err
		}},
		{"missing audit", func(ctx context.Context, c *clientv3.Client, k commitKeys, _ controller.CommitResult) error {
			_, err := c.Delete(ctx, k.audit)
			return err
		}},
		{"missing identity", func(ctx context.Context, c *clientv3.Client, k commitKeys, _ controller.CommitResult) error {
			_, err := c.Delete(ctx, k.identity)
			return err
		}},
		{"missing current and identity with history", func(ctx context.Context, c *clientv3.Client, k commitKeys, _ controller.CommitResult) error {
			_, err := c.Txn(ctx).Then(clientv3.OpDelete(k.current), clientv3.OpDelete(k.identity)).Commit()
			return err
		}},
		{"same transaction rewrite of all current history", func(ctx context.Context, c *clientv3.Client, k commitKeys, _ controller.CommitResult) error {
			keys := []string{k.current, k.version, k.work, k.audit}
			ops := make([]clientv3.Op, 0, len(keys))
			for _, key := range keys {
				value, err := c.Get(ctx, key)
				if err != nil || len(value.Kvs) != 1 {
					return fmt.Errorf("cannot read original record")
				}
				ops = append(ops, clientv3.OpPut(key, string(value.Kvs[0].Value)))
			}
			_, err := c.Txn(ctx).Then(ops...).Commit()
			return err
		}},
		{"corrupt current", func(ctx context.Context, c *clientv3.Client, k commitKeys, _ controller.CommitResult) error {
			_, err := c.Put(ctx, k.current, `{"revision":1,"content_digest":"`+strings.Repeat("a", 64)+`","work_id":"work-`+strings.Repeat("b", 64)+`"}`)
			return err
		}},
		{"idempotency points to wrong work", func(ctx context.Context, c *clientv3.Client, k commitKeys, result controller.CommitResult) error {
			value := idempotencyRecord{SchemaVersion: 1, ResourceID: "p", RequestDigest: strings.Repeat("c", 64), Result: controller.CommitResult{Revision: result.Revision, WorkID: "work-" + strings.Repeat("d", 64)}}
			data, err := json.Marshal(value)
			if err != nil {
				return err
			}
			_, err = c.Put(ctx, k.idem, string(data))
			return err
		}},
		{"idempotency digest alone changed", func(ctx context.Context, c *clientv3.Client, k commitKeys, _ controller.CommitResult) error {
			value, err := c.Get(ctx, k.idem)
			if err != nil || len(value.Kvs) != 1 {
				return fmt.Errorf("cannot read idempotency record")
			}
			var record idempotencyRecord
			if err := decode(value.Kvs[0].Value, &record); err != nil {
				return err
			}
			record.RequestDigest = strings.Repeat("c", 64)
			data, err := json.Marshal(record)
			if err != nil {
				return err
			}
			_, err = c.Put(ctx, k.idem, string(data))
			return err
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := "/corruption/" + component(tt.name)
			store := &Store{client: client, root: root}
			grant := seedGrant(t, client, root, "a")
			s := serviceFor(t, store, map[string]controller.CommitAuthorization{"a": grant})
			request := commitRequest("a", "p", "create", "original")
			result, err := submitBounded(s, request)
			if err != nil {
				t.Fatal(err)
			}
			keys := keysFor(root, controller.AtomicCommit{TenantID: "a", ResourceID: "p", IdempotencyKey: "create"}, result.Revision, result.WorkID)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := tt.mutate(ctx, client, keys, result); err != nil {
				t.Fatal(err)
			}
			if got, err := submitBounded(s, request); !errors.Is(err, controller.ErrOutcomeUnknown) || got != (controller.CommitResult{}) {
				t.Fatalf("damaged authority yielded replay: %#v, %v", got, err)
			}
			if !strings.HasPrefix(tt.name, "idempotency") {
				update := commitRequest("a", "p", "update", "changed")
				update.Precondition, update.ExpectedRevision = controller.UpdateRevision, result.Revision
				if got, err := submitBounded(s, update); !errors.Is(err, controller.ErrOutcomeUnknown) || got != (controller.CommitResult{}) {
					t.Fatalf("damaged authority accepted update: %#v, %v", got, err)
				}
			}
			if tt.name == "missing current and identity with history" {
				if got, err := submitBounded(s, commitRequest("a", "p", "recreate", "new")); !errors.Is(err, controller.ErrOutcomeUnknown) || got != (controller.CommitResult{}) {
					t.Fatalf("surviving history permitted unsafe recreate: %#v, %v", got, err)
				}
			}
		})
	}
}

func TestIsolatedEtcdReferenceRewriteBetweenReadAndWriteIsFenced(t *testing.T) {
	var armed atomic.Bool
	seen := make(chan struct{}, 1)
	resume := make(chan struct{})
	intercept := func(ctx context.Context, method string, request, reply any, connection *grpc.ClientConn, invoke grpc.UnaryInvoker, options ...grpc.CallOption) error {
		err := invoke(ctx, method, request, reply, connection, options...)
		if err != nil || method != "/etcdserverpb.KV/Txn" {
			return err
		}
		txnRequest, requestOK := request.(*etcdserverpb.TxnRequest)
		txnResponse, responseOK := reply.(*etcdserverpb.TxnResponse)
		if requestOK && responseOK && len(txnRequest.Success) != 0 && txnRequest.Success[0].GetRequestRange() != nil &&
			strings.Contains(string(txnRequest.Success[0].GetRequestRange().Key), "/versions/") && txnResponse.Succeeded && armed.CompareAndSwap(true, false) {
			seen <- struct{}{}
			select {
			case <-resume:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}
	client := sandboxEtcd(t, intercept)
	root := "/switchyard-test-v1"
	store := &Store{client: client, root: root}
	grant := seedGrant(t, client, root, "a")
	s := serviceFor(t, store, map[string]controller.CommitAuthorization{"a": grant})
	created, err := submitBounded(s, commitRequest("a", "p", "create", "original"))
	if err != nil {
		t.Fatal(err)
	}
	keys := keysFor(root, controller.AtomicCommit{TenantID: "a", ResourceID: "p", IdempotencyKey: "create"}, created.Revision, created.WorkID)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	version, err := client.Get(ctx, keys.version)
	if err != nil || len(version.Kvs) != 1 {
		t.Fatalf("read current version: %#v, %v", version, err)
	}
	update := commitRequest("a", "p", "update", "changed")
	update.Precondition, update.ExpectedRevision = controller.UpdateRevision, created.Revision
	result := make(chan error, 1)
	armed.Store(true)
	go func() {
		_, err := submitBounded(s, update)
		result <- err
	}()
	select {
	case <-seen:
	case <-time.After(5 * time.Second):
		close(resume)
		t.Fatal("reference read was not reached")
	}
	_, err = client.Put(ctx, keys.version, string(version.Kvs[0].Value))
	close(resume)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.Is(err, controller.ErrOutcomeUnknown) {
		t.Fatalf("rewritten reference must not allow success: %v", err)
	}
	updateKeys := keysFor(root, controller.AtomicCommit{TenantID: "a", ResourceID: "p", IdempotencyKey: "update"}, 0, "unused")
	written, err := client.Get(ctx, updateKeys.idem)
	if err != nil || len(written.Kvs) != 0 {
		t.Fatalf("update wrote despite reference rewrite: %#v, %v", written, err)
	}
}

func TestKeysHaveUnambiguousTenantAndComponentBoundaries(t *testing.T) {
	a := keysFor("/test", controller.AtomicCommit{TenantID: "a/b", ResourceID: "c", IdempotencyKey: "d"}, 1, "work")
	b := keysFor("/test", controller.AtomicCommit{TenantID: "a", ResourceID: "b/c", IdempotencyKey: "d"}, 1, "work")
	if a.current == b.current || a.idem == b.idem || a.fence == b.fence {
		t.Fatalf("component key collision: %#v %#v", a, b)
	}
	if makeWorkID("a/b", "c") == makeWorkID("a", "b/c") {
		t.Fatal("work ID component collision")
	}
	if reflect.DeepEqual(a, b) || fmt.Sprint(a) == fmt.Sprint(b) {
		t.Fatal("distinct scopes collapsed")
	}
}

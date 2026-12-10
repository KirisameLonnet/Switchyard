package etcd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc"

	"switchyard/internal/backup"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// TestSnapshotRestoreDrill snapshots two real etcd members with the product
// backup job, restores them with etcdutl into new data directories, and then
// proves that intent, the independent recovery head and the node signature
// chain all survived, and that a new intent can still be committed.
//
// It is opt-in because it runs three verified binaries and two real members.
func TestSnapshotRestoreDrill(t *testing.T) {
	etcdBinary := verifiedDrillBinary(t, "SWITCHYARD_ETCD_TEST_BINARY",
		"b185e71ff67f3f35661fea57967bca11225b3e6268288fccae0cf5d23aecf8c8")
	etcdctl := verifiedDrillBinary(t, "SWITCHYARD_ETCDCTL_TEST_BINARY",
		"fc2721bb95ba175a550b6da208b58822c104d58b9e1659a8b0b4897f080b533c")
	etcdutl := verifiedDrillBinary(t, "SWITCHYARD_ETCDUTL_TEST_BINARY",
		"6ed0d9dbc0cc24274461feffca5badbeed23e10144b50fe983ef86ea0b25e6cc")

	dir, err := os.MkdirTemp("", "swy-drill-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()

	// Two independent single-member clusters over private Unix sockets.
	intent := newDrillMember(t, etcdBinary, dir, "intent")
	recovery := newDrillMember(t, etcdBinary, dir, "recovery")
	intentClient := intent.start(ctx, t)
	recoveryClient := recovery.start(ctx, t)

	clusterID := func(client *clientv3.Client) uint64 {
		t.Helper()
		response, err := client.Get(ctx, "/drill")
		if err != nil || response.Header.ClusterId == 0 {
			t.Fatalf("cluster id: %v", err)
		}
		return response.Header.ClusterId
	}
	signerKey, signerPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const root, headKey, tenant, resource, idempotency = "/switchyard", "/recovery/head", "tenant", "policy", "drill-key"
	node := domain.NodeRecoveryScope{TenantID: tenant, NodeID: "router", NamespaceID: "root"}
	observationScope := domain.InventoryObservationScope{NodeRecoveryScope: node, IngressPointID: "lan"}
	source := domain.InventorySource{Kind: domain.InventoryLinuxNetlink, NativeKey: "native-domain"}
	writerCertificate := tls.Certificate{Certificate: [][]byte{[]byte("drill controller certificate")}}
	head := WriterHead{
		AuthorityID: "recovery-authority", Epoch: "epoch-1", Generation: 1, State: "active",
		IntentClusterID:  clusterID(intentClient),
		IntentRoot:       root,
		IntentServerKeys: []string{digestBytes([]byte("intent-server-key"))},
		WriterCertificates: []string{
			digestBytes(writerCertificate.Certificate[0]),
		},
		RoutedSigners: []domain.NodeRecoverySigner{{Scope: node,
			PublicKey: base64.RawURLEncoding.EncodeToString(signerKey)}},
	}
	if err := BootstrapWriterHead(ctx, recoveryClient, intentClient, headKey, root, clusterID(recoveryClient), head); err != nil {
		t.Fatalf("bootstrap recovery head: %v", err)
	}
	fence, err := NewWriterFence(ctx, recoveryClient, headKey, clusterID(recoveryClient),
		head.AuthorityID, head.Epoch, writerCertificate, Timeouts{})
	if err != nil {
		t.Fatalf("read issued head: %v", err)
	}
	store, err := NewFencedCommitStore(ctx, intentClient, root, fence, Timeouts{})
	if err != nil {
		t.Fatalf("open fenced store: %v", err)
	}

	grant := seedGrant(t, intentClient, root, tenant)
	service := serviceFor(t, store, map[string]controller.CommitAuthorization{tenant: grant})
	first := commitRequest(tenant, resource, idempotency, "restore-drill")
	committed, err := submitBounded(service, first)
	if err != nil {
		t.Fatalf("commit intent before snapshot: %v", err)
	}
	snapshot := domain.InventorySnapshot{Complete: true, Visibility: domain.SubjectIndividual,
		Interfaces: []domain.InventoryInterface{{InterfaceID: "stable-local-id", Identity: domain.InventoryInterfaceKnown,
			NativeConfigID: "native-config-id", NativeName: "lan0", AddressFamilies: []string{"ipv4"},
			Link: domain.InventoryLinkUp, MTU: 1500}}}
	recorded := domain.InventoryObservation{SchemaVersion: domain.InventoryObservationVersion,
		AuthorityID: head.AuthorityID, AuthorityEpoch: head.Epoch, AuthorityGeneration: head.Generation,
		Scope: observationScope, Source: source, BootID: uuid.NewString(), Sequence: 1,
		ObservedAt: time.Now().UTC().Format(time.RFC3339Nano), SnapshotHash: hashInventorySnapshot(t, snapshot), Snapshot: snapshot}
	proof, err := domain.SignInventoryObservation(recorded, signerPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RecordInventoryObservation(ctx, node, proof); err != nil {
		t.Fatalf("record node signature before snapshot: %v", err)
	}
	wantDigest := sha256.Sum256(first.Content)
	// Prove the record is in the cluster before the snapshot is taken.
	pre := keysFor(root, controller.AtomicCommit{TenantID: tenant, ResourceID: resource}, 0, "")
	if before, err := intentClient.Get(ctx, pre.current); err != nil || len(before.Kvs) != 1 {
		t.Fatalf("intent record %q is not in the live cluster: %v", pre.current, err)
	}

	// Run the product backup job against both members.
	snapshots := filepath.Join(dir, "snapshots")
	config := backup.Config{
		Site:      "drill",
		Directory: snapshots,
		Targets: []backup.Target{
			{Name: backup.TargetIntent, Endpoints: []string{"unix://" + intent.socket}},
			{Name: backup.TargetRecovery, Endpoints: []string{"unix://" + recovery.socket}},
		},
		Etcdctl:         etcdctl,
		MetricsTextfile: filepath.Join(dir, "switchyard-backup.prom"),
	}
	result, err := backup.Run(ctx, config, backup.ExecRunner{}, time.Now())
	if err != nil {
		t.Fatalf("backup run: %v %+v", err, result)
	}
	files := map[string]string{}
	for _, target := range result.Targets {
		if target.Error != "" || target.SHA256 == "" || target.Revision <= 0 {
			t.Fatalf("backup target %+v did not produce a verified snapshot", target)
		}
		files[target.Target] = target.File
	}
	if files[backup.TargetIntent] == "" || files[backup.TargetRecovery] == "" {
		t.Fatal("backup did not snapshot both authoritative clusters")
	}

	// Stop both clusters and restore each snapshot into a fresh data directory.
	intent.stop(t)
	recovery.stop(t)
	restoredIntent := filepath.Join(dir, "restored-intent")
	restoredRecovery := filepath.Join(dir, "restored-recovery")
	for target, dataDir := range map[string]string{
		backup.TargetIntent: restoredIntent, backup.TargetRecovery: restoredRecovery} {
		status := snapshotStatus(t, ctx, etcdutl, files[target])
		if status.Revision <= 0 || status.TotalKey <= 0 || status.Hash == 0 {
			t.Fatalf("snapshot %s has no usable status: %+v", target, status)
		}
		restoreSnapshot(t, ctx, etcdutl, files[target], dataDir, target)
	}
	intent.restoredDataDir, recovery.restoredDataDir = restoredIntent, restoredRecovery
	intentClient = intent.startRestored(ctx, t)
	recoveryClient = recovery.startRestored(ctx, t)

	// Intent: the committed record is byte-identical and a new commit works.
	restoredFence, err := NewWriterFence(ctx, recoveryClient, headKey, clusterID(recoveryClient),
		head.AuthorityID, head.Epoch, writerCertificate, Timeouts{})
	if err != nil {
		t.Fatalf("restored head is not the issued head: %v", err)
	}
	if got, want := mustJSON(restoredFence.head), mustJSON(head); got != want {
		t.Fatalf("restored head differs:\n got %s\nwant %s", got, want)
	}
	restoredStore, err := NewFencedCommitStore(ctx, intentClient, root, restoredFence, Timeouts{})
	if err != nil {
		t.Fatalf("open restored fenced store: %v", err)
	}
	keys := keysFor(root, controller.AtomicCommit{TenantID: tenant, ResourceID: resource}, 0, "")
	response, err := intentClient.Get(ctx, keys.current)
	if err != nil || len(response.Kvs) != 1 {
		t.Fatalf("restored intent is unreadable: %v", err)
	}
	var current currentRecord
	if json.Unmarshal(response.Kvs[0].Value, &current) != nil || current.Revision != committed.Revision ||
		current.Digest != hex.EncodeToString(wantDigest[:]) {
		t.Fatalf("restored intent record changed: %+v", current)
	}
	restoredService := serviceFor(t, restoredStore, map[string]controller.CommitAuthorization{tenant: grant})
	// A restored cluster must accept further intent, not just replay history.
	if _, err := submitBounded(restoredService, commitRequest(tenant, "post-restore-policy", "after-restore", "new")); err != nil {
		t.Fatalf("restored intent cluster rejects new writes: %v", err)
	}

	// Node signature chain: the proof and the registered signer both survive,
	// and the signature still verifies against the restored head.
	view, err := restoredStore.LookupInventoryObservation(ctx, observationScope, source)
	if err != nil || view.LastObservation == nil || view.LastObservation.Signature != proof.Signature {
		t.Fatalf("restored inventory proof missing: %+v, %v", view, err)
	}
	if err := view.LastObservation.Verify(restoredFence.head.AuthorityID, restoredFence.head.RoutedSigners[0]); err != nil {
		t.Fatalf("restored node signature does not verify: %v", err)
	}
	if !slicesEqual(restoredFence.head.RoutedSigners, head.RoutedSigners) {
		t.Fatal("restored routed signers differ from the issued head")
	}
	t.Logf("restored %d snapshots; intent revision %d, recovery head %s/%s generation %d, node signature verified",
		len(files), committed.Revision, head.AuthorityID, head.Epoch, head.Generation)
}

func plainBase(path string) bool {
	return filepath.Base(path) != "." && filepath.Base(path) != string(filepath.Separator) && filepath.Dir(path) != path
}

func mustJSON(value any) string {
	raw, err := json.Marshal(value)
	if err != nil {
		return "unencodable"
	}
	return string(raw)
}

func slicesEqual[T comparable](a, b []T) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

type drillMember struct {
	name, binary, token, socket string
	dataDir, restoredDataDir    string
	command                     *exec.Cmd
	done                        chan error
	logs                        bytes.Buffer
}

func newDrillMember(t *testing.T, binary, dir, name string) *drillMember {
	t.Helper()
	member := &drillMember{name: name, binary: binary, token: "drill-" + name,
		dataDir: filepath.Join(dir, "data-"+name), socket: filepath.Join(dir, name+".sock")}
	return member
}

func (m *drillMember) start(ctx context.Context, t *testing.T) *clientv3.Client {
	t.Helper()
	return m.launch(ctx, t, "new", m.dataDir)
}

func (m *drillMember) startRestored(ctx context.Context, t *testing.T) *clientv3.Client {
	t.Helper()
	return m.launch(ctx, t, "existing", m.restoredDataDir)
}

func (m *drillMember) launch(ctx context.Context, t *testing.T, state, dataDir string) *clientv3.Client {
	t.Helper()
	peer := "http://127.0.0.1:0"
	m.command = exec.Command(m.binary, "--name="+m.name, "--data-dir="+dataDir,
		"--listen-client-urls=unix://"+m.socket, "--advertise-client-urls="+peer,
		"--listen-peer-urls="+peer, "--initial-advertise-peer-urls="+peer,
		"--initial-cluster="+m.name+"="+peer, "--initial-cluster-state="+state,
		"--initial-cluster-token="+m.token, "--log-level=error")
	m.command.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	m.command.Stdout, m.command.Stderr = &m.logs, &m.logs
	if err := m.command.Start(); err != nil {
		t.Fatal(err)
	}
	m.done = make(chan error, 1)
	go func() { m.done <- m.command.Wait() }()
	client, err := clientv3.New(clientv3.Config{Endpoints: []string{peer},
		DialTimeout: 3 * time.Second, DialOptions: []grpc.DialOption{
			grpc.WithContextDialer(func(dialCtx context.Context, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(dialCtx, "unix", m.socket)
			})}})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		probe, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
		_, probeErr := client.Get(probe, "/drill")
		cancel()
		if probeErr == nil {
			t.Cleanup(func() { _ = client.Close() })
			return client
		}
		select {
		case processErr := <-m.done:
			m.done <- processErr
			t.Fatalf("%s exited before readiness: %v; %s", m.name, processErr, m.logs.String())
		default:
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("%s did not become ready: %s", m.name, m.logs.String())
	return nil
}

func (m *drillMember) stop(t *testing.T) {
	t.Helper()
	if m.command == nil || m.command.Process == nil {
		return
	}
	_ = m.command.Process.Signal(syscall.SIGTERM)
	select {
	case <-m.done:
	case <-time.After(15 * time.Second):
		_ = m.command.Process.Kill()
		<-m.done
	}
	m.command = nil
}

type drillSnapshotStatus struct {
	Hash     uint32 `json:"hash"`
	Revision int64  `json:"revision"`
	TotalKey int64  `json:"totalKey"`
}

func snapshotStatus(t *testing.T, ctx context.Context, etcdutl, file string) drillSnapshotStatus {
	t.Helper()
	raw, err := exec.CommandContext(ctx, etcdutl, "snapshot", "status", "-w", "json", file).Output()
	if err != nil {
		t.Fatalf("etcdutl snapshot status: %v", err)
	}
	var status drillSnapshotStatus
	if err := json.Unmarshal(raw, &status); err != nil {
		t.Fatalf("etcdutl snapshot status output: %v", err)
	}
	return status
}

func restoreSnapshot(t *testing.T, ctx context.Context, etcdutl, file, dataDir, name string) {
	t.Helper()
	peer := "http://127.0.0.1:0"
	output, err := exec.CommandContext(ctx, etcdutl, "snapshot", "restore", file,
		"--data-dir", dataDir, "--name", name, "--initial-cluster", name+"="+peer,
		"--initial-advertise-peer-urls", peer, "--initial-cluster-token", "drill-"+name).CombinedOutput()
	if err != nil {
		t.Fatalf("etcdutl snapshot restore %s: %v; %s", name, err, output)
	}
}

// verifiedDrillBinary checks and copies an opt-in binary exactly like the
// sandboxed etcd fixture, so the drill executes only the verified artifact.
func verifiedDrillBinary(t *testing.T, variable, expected string) string {
	t.Helper()
	source := os.Getenv(variable)
	if source == "" {
		t.Skipf("set %s to the verified etcd v3.6.17 binary for the restore drill", variable)
	}
	if !filepath.IsAbs(source) {
		t.Fatalf("%s must be an absolute path", variable)
	}
	file, err := openEtcdSource(source)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	contents, err := io.ReadAll(io.LimitReader(file, 64<<20+1))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(contents)
	if hex.EncodeToString(sum[:]) != expected {
		t.Fatalf("%s is not the verified v3.6.17 linux/amd64 artifact", variable)
	}
	dir, err := os.MkdirTemp("", "swy-tool-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	// Name the copy after the source so etcdctl and etcdutl keep their own
	// temporary directories and cannot be confused for one another.
	path := filepath.Join(dir, filepath.Base(source))
	if !plainBase(path) {
		t.Fatalf("%s has an unusable file name", variable)
	}
	if err := os.WriteFile(path, contents, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

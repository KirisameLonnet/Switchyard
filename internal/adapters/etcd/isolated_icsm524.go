//go:build switchyard_isolated_test

package etcd

// This opt-in fixture is not a production constructor. It starts a new,
// hash-pinned etcd in a verified disposable loopback-only container; it never
// accepts a client, endpoint, or existing authority. Its snapshot is synthetic.
import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"go.etcd.io/etcd/api/v3/etcdserverpb"
	clientv3 "go.etcd.io/etcd/client/v3"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type Isolated524 struct {
	Store     controller.CommitStore
	Grant     controller.CommitAuthorization
	client    *clientv3.Client
	process   *os.Process
	done      chan error
	dir       string
	barrierMu sync.Mutex
	barrier   *concurrent524
	raceMu    sync.Mutex
	race      *fenceRace524
}

type fenceRace524 struct {
	triggered bool
	after     [32]byte
	err       error
}

type concurrent524 struct {
	mu         sync.Mutex
	currentMod int64
	keys       map[string]bool
	invalid    bool
	released   bool
	release    chan struct{}
}

// interceptConcurrent waits only on the two fixture update write transactions,
// after each has read and compared the same captured current record. Other
// etcd requests pass through untouched; timeout/cancellation fails closed.
func (f *Isolated524) interceptConcurrent(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
	if err := f.interceptFenceRace(ctx, method, req); err != nil {
		return err
	}
	f.barrierMu.Lock()
	b := f.barrier
	f.barrierMu.Unlock()
	if b == nil || method != "/etcdserverpb.KV/Txn" {
		return invoker(ctx, method, req, reply, cc, opts...)
	}
	txn, ok := req.(*etcdserverpb.TxnRequest)
	if !ok {
		return invoker(ctx, method, req, reply, cc, opts...)
	}
	root := "/icsm-524-fresh/tenants/" + component("tenant-a")
	resource := root + "/resources/" + component("resource-a")
	idem := ""
	version := false
	for _, op := range txn.Success {
		if put := op.GetRequestPut(); put != nil {
			key := string(put.Key)
			if key == root+"/idempotency/"+component("concurrent-a") || key == root+"/idempotency/"+component("concurrent-b") {
				idem = key
			}
			if key == resource+"/versions/00000000000000000002" {
				version = true
			}
		}
	}
	if idem == "" || !version {
		return invoker(ctx, method, req, reply, cc, opts...)
	}
	mod := int64(0)
	for _, cmp := range txn.Compare {
		if string(cmp.Key) == resource+"/current" && cmp.Target == etcdserverpb.Compare_MOD && cmp.Result == etcdserverpb.Compare_EQUAL && len(cmp.RangeEnd) == 0 {
			mod = cmp.GetModRevision()
		}
	}
	b.mu.Lock()
	if mod != b.currentMod || b.keys[idem] {
		b.invalid = true
	}
	b.keys[idem] = true
	if len(b.keys) == 2 && !b.released {
		b.released = true
		close(b.release)
	}
	b.mu.Unlock()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-b.release:
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return errors.New("isolated write barrier timed out")
	}
	return invoker(ctx, method, req, reply, cc, opts...)
}

// ArmFenceRace intercepts only the fresh fixture's race-commit write. The
// transaction is held after the store's authority read and immediately before
// it is sent, while the same private etcd fence is moved to transition.
func (f *Isolated524) ArmFenceRace() error {
	f.raceMu.Lock()
	defer f.raceMu.Unlock()
	if f.race != nil {
		return errors.New("fixture fence race already armed")
	}
	f.race = &fenceRace524{}
	return nil
}

func (f *Isolated524) interceptFenceRace(ctx context.Context, method string, req any) error {
	if method != "/etcdserverpb.KV/Txn" {
		return nil
	}
	txn, ok := req.(*etcdserverpb.TxnRequest)
	if !ok {
		return nil
	}
	keys := keysFor("/icsm-524-fresh", controller.AtomicCommit{TenantID: "tenant-a", ResourceID: "resource-a", IdempotencyKey: "race-commit"}, 1, "unused")
	foundIdem, foundVersion, foundFence := false, false, false
	for _, op := range txn.Success {
		if put := op.GetRequestPut(); put != nil {
			foundIdem = foundIdem || string(put.Key) == keys.idem
			foundVersion = foundVersion || string(put.Key) == keys.version
		}
	}
	for _, cmp := range txn.Compare {
		if string(cmp.Key) == keys.fence && cmp.Target == etcdserverpb.Compare_MOD && cmp.Result == etcdserverpb.Compare_EQUAL && cmp.GetModRevision() == int64(f.Grant.Fence.Revision) && len(cmp.RangeEnd) == 0 {
			foundFence = true
		}
	}
	if !foundIdem || !foundVersion || !foundFence {
		return nil
	}
	f.raceMu.Lock()
	if f.race == nil || f.race.triggered {
		f.raceMu.Unlock()
		return nil
	}
	f.race.triggered = true
	f.raceMu.Unlock()
	bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err := f.CloseFixtureFence(bounded)
	var after [32]byte
	if err == nil {
		after, err = f.Snapshot(bounded)
	}
	f.raceMu.Lock()
	f.race.after, f.race.err = after, err
	f.raceMu.Unlock()
	return err
}

// FenceRaceSnapshot is available only if the intercepted write really ran.
func (f *Isolated524) FenceRaceSnapshot() ([32]byte, error) {
	f.raceMu.Lock()
	defer f.raceMu.Unlock()
	if f.race == nil || !f.race.triggered || f.race.err != nil || f.race.after == ([32]byte{}) {
		return [32]byte{}, errors.New("fixture fence race did not complete")
	}
	return f.race.after, nil
}

// CloseFixtureFence applies only an active -> transition CAS to the private
// fixture's fence. The prepared change and epoch are synthetic test evidence.
func (f *Isolated524) CloseFixtureFence(ctx context.Context) error {
	if f == nil || f.client == nil || ctx == nil {
		return errors.New("fixture fence unavailable")
	}
	base := f.Grant.Fence.Fence
	prepared := domain.AuthPreparedChange{TenantID: base.TenantID, AuthorityEpoch: base.AuthorityEpoch, Verified: true, Operation: domain.AuthFenceOperation{ID: "fixture-fence-race", ChangeDigest: strings.Repeat("c", 64), BaseGeneration: base.Generation, BaseSnapshot: base.Snapshot, PreparationRevision: 1}}
	proposal, err := controller.BeginAuthChange(f.Grant.Fence, f.Grant.Epoch, prepared)
	if err != nil || proposal.Next == nil {
		return errors.New("fixture fence proposal unavailable")
	}
	value, err := json.Marshal(proposal.Next)
	if err != nil {
		return errors.New("fixture fence proposal unavailable")
	}
	keys := keysFor("/icsm-524-fresh", controller.AtomicCommit{TenantID: "tenant-a"}, 0, "unused")
	result, err := f.client.Txn(ctx).If(authConditions(keys, proposal.Preconditions)...).Then(clientv3.OpPut(keys.fence, string(value))).Commit()
	if err != nil || !result.Succeeded {
		return errors.New("fixture fence transition unavailable")
	}
	return nil
}

// ArmConcurrent is test-only and records the exact pre-update authority state.
func (f *Isolated524) ArmConcurrent(before *Isolated524State) error {
	if before == nil {
		return errors.New("fixture state unavailable")
	}
	keys := keysFor("/icsm-524-fresh", controller.AtomicCommit{TenantID: "tenant-a", ResourceID: "resource-a"}, 0, "unused")
	current, ok := before.values[keys.current]
	if !ok || current.revision <= 0 {
		return errors.New("fixture current unavailable")
	}
	f.barrierMu.Lock()
	defer f.barrierMu.Unlock()
	if f.barrier != nil {
		return errors.New("fixture barrier already armed")
	}
	f.barrier = &concurrent524{currentMod: current.revision, keys: make(map[string]bool), release: make(chan struct{})}
	return nil
}

// CurrentRevision reports only the fresh fixture's single test resource.
func (f *Isolated524) CurrentRevision(ctx context.Context) (uint64, error) {
	keys := keysFor("/icsm-524-fresh", controller.AtomicCommit{TenantID: "tenant-a", ResourceID: "resource-a"}, 0, "unused")
	r, err := f.client.Get(ctx, keys.current)
	if err != nil || len(r.Kvs) != 1 {
		return 0, errors.New("fixture current unavailable")
	}
	var current currentRecord
	if json.Unmarshal(r.Kvs[0].Value, &current) != nil {
		return 0, errors.New("fixture current invalid")
	}
	return current.Revision, nil
}

// Snapshot covers all keys, values and modification revisions under the
// /icsm-524-fresh/ fixture prefix, without exposing their contents to logs.
func (f *Isolated524) Snapshot(ctx context.Context) ([32]byte, error) {
	var zero [32]byte
	r, err := f.client.Get(ctx, "/icsm-524-fresh/", clientv3.WithPrefix(), clientv3.WithLimit(256), clientv3.WithSort(clientv3.SortByKey, clientv3.SortAscend))
	if err != nil || r.More {
		return zero, errors.New("fixture snapshot unavailable")
	}
	h := sha256.New()
	var b [8]byte
	for _, kv := range r.Kvs {
		for _, v := range [][]byte{kv.Key, kv.Value} {
			binary.BigEndian.PutUint64(b[:], uint64(len(v)))
			_, _ = h.Write(b[:])
			_, _ = h.Write(v)
		}
		binary.BigEndian.PutUint64(b[:], uint64(kv.ModRevision))
		_, _ = h.Write(b[:])
	}
	copy(zero[:], h.Sum(nil))
	return zero, nil
}

type isolated524Value struct {
	value    string
	revision int64
}
type Isolated524State struct{ values map[string]isolated524Value }

// Capture isolates the complete, bounded fixture prefix for a transaction
// comparison; its contents remain private to this test-only package API.
func (f *Isolated524) Capture(ctx context.Context) (*Isolated524State, error) {
	r, err := f.client.Get(ctx, "/icsm-524-fresh/", clientv3.WithPrefix(), clientv3.WithLimit(256))
	if err != nil || r.More {
		return nil, errors.New("fixture state unavailable")
	}
	s := &Isolated524State{values: make(map[string]isolated524Value, len(r.Kvs))}
	for _, kv := range r.Kvs {
		s.values[string(kv.Key)] = isolated524Value{value: string(kv.Value), revision: kv.ModRevision}
	}
	return s, nil
}

// VerifyFenceOnly checks the entire fixture prefix, including revisions. It
// accepts exactly the expected transition and no intent or other key changes.
func (f *Isolated524) VerifyFenceOnly(ctx context.Context, before *Isolated524State) error {
	bad := errors.New("fixture changes exceeded fence transition")
	if before == nil {
		return bad
	}
	after, err := f.Capture(ctx)
	if err != nil || len(after.values) != len(before.values) {
		return bad
	}
	keys := keysFor("/icsm-524-fresh", controller.AtomicCommit{TenantID: "tenant-a"}, 0, "unused")
	base := f.Grant.Fence.Fence
	prepared := domain.AuthPreparedChange{TenantID: base.TenantID, AuthorityEpoch: base.AuthorityEpoch, Verified: true, Operation: domain.AuthFenceOperation{ID: "fixture-fence-race", ChangeDigest: strings.Repeat("c", 64), BaseGeneration: base.Generation, BaseSnapshot: base.Snapshot, PreparationRevision: 1}}
	proposal, err := controller.BeginAuthChange(f.Grant.Fence, f.Grant.Epoch, prepared)
	if err != nil || proposal.Next == nil {
		return bad
	}
	expected, err := json.Marshal(proposal.Next)
	if err != nil {
		return bad
	}
	for key, old := range before.values {
		current, ok := after.values[key]
		if !ok {
			return bad
		}
		if key == keys.fence {
			if old.revision != int64(f.Grant.Fence.Revision) || current.revision <= old.revision || current.value != string(expected) {
				return bad
			}
		} else if current != old {
			return bad
		}
	}
	if _, ok := before.values[keys.fence]; !ok {
		return bad
	}
	return nil
}

// VerifyOneUpdate requires exactly the original current pointer to change and
// one new version, idempotency record, work record and audit record to appear,
// all at the same etcd modification revision. Every other fixture key remains
// byte-for-byte and revision identical.
func (f *Isolated524) VerifyOneUpdate(ctx context.Context, before *Isolated524State, winnerKey, winnerWork, expectedActor string, expectedContent []byte) error {
	bad := errors.New("fixture did not contain exactly one update")
	if before == nil {
		return bad
	}
	f.barrierMu.Lock()
	barrier := f.barrier
	f.barrierMu.Unlock()
	if barrier == nil {
		return bad
	}
	barrier.mu.Lock()
	barrierOK := !barrier.invalid && barrier.released && len(barrier.keys) == 2
	barrier.mu.Unlock()
	if !barrierOK || (winnerKey != "concurrent-a" && winnerKey != "concurrent-b") || winnerWork == "" || expectedActor == "" || len(expectedContent) == 0 {
		return bad
	}
	after, err := f.Capture(ctx)
	if err != nil {
		return bad
	}
	root := "/icsm-524-fresh/tenants/" + component("tenant-a")
	resource := root + "/resources/" + component("resource-a")
	current := resource + "/current"
	currentBefore, ok := before.values[current]
	if !ok {
		return bad
	}
	currentAfter, ok := after.values[current]
	if !ok || currentAfter == currentBefore || currentAfter.revision <= currentBefore.revision {
		return bad
	}
	var prev, next currentRecord
	if json.Unmarshal([]byte(currentBefore.value), &prev) != nil || json.Unmarshal([]byte(currentAfter.value), &next) != nil || prev.Revision != 1 || next.Revision != 2 || next.WorkID != winnerWork || winnerWork != makeWorkID("tenant-a", winnerKey) {
		return bad
	}
	for key, value := range before.values {
		if key == current {
			continue
		}
		if newValue, ok := after.values[key]; !ok || newValue != value {
			return bad
		}
	}
	if len(after.values) != len(before.values)+5 {
		return bad
	}
	seen := [5]bool{}
	var requestDigest, auditDigest string
	for key, value := range after.values {
		if _, ok := before.values[key]; ok {
			continue
		}
		if value.revision != currentAfter.revision {
			return bad
		}
		switch {
		case key == resource+"/versions/00000000000000000002":
			var v versionRecord
			if json.Unmarshal([]byte(value.value), &v) != nil || v.TenantID != "tenant-a" || v.ResourceID != "resource-a" || v.Revision != 2 || v.Digest != next.Digest || !bytes.Equal(v.Content, expectedContent) {
				return bad
			}
			contentHash := sha256.Sum256(v.Content)
			if hex.EncodeToString(contentHash[:]) != next.Digest {
				return bad
			}
			seen[0] = true
		case strings.HasPrefix(key, root+"/idempotency/"):
			if key != root+"/idempotency/"+component(winnerKey) {
				return bad
			}
			var v idempotencyRecord
			if json.Unmarshal([]byte(value.value), &v) != nil || v.ResourceID != "resource-a" || v.Result.Revision != 2 || v.Result.WorkID != next.WorkID {
				return bad
			}
			requestDigest = v.RequestDigest
			seen[1] = true
		case key == root+"/work/"+component(next.WorkID):
			var v workRecord
			if json.Unmarshal([]byte(value.value), &v) != nil || v.TenantID != "tenant-a" || v.ResourceID != "resource-a" || v.Revision != 2 || v.WorkID != next.WorkID {
				return bad
			}
			seen[2] = true
		case key == root+"/audit/"+component(next.WorkID):
			var v auditRecord
			if json.Unmarshal([]byte(value.value), &v) != nil || v.TenantID != "tenant-a" || v.ResourceID != "resource-a" || v.Revision != 2 || v.WorkID != next.WorkID || v.ActorID != expectedActor || v.RequestDigest == "" {
				return bad
			}
			// Iteration order is unspecified; compare the digest below.
			auditDigest = v.RequestDigest
			seen[3] = true
		case key == resource+"/work-index/00000000000000000002":
			if value.value != next.WorkID {
				return bad
			}
			seen[4] = true
		default:
			return bad
		}
	}
	for _, found := range seen {
		if !found {
			return bad
		}
	}
	if requestDigest == "" || requestDigest != auditDigest {
		return bad
	}
	expectedRequest := digestRequest(controller.AtomicCommit{TenantID: "tenant-a", ResourceID: "resource-a", ActorID: expectedActor, Precondition: controller.UpdateRevision, ExpectedRevision: 1, Content: expectedContent})
	if hex.EncodeToString(expectedRequest[:]) != requestDigest {
		return bad
	}
	return nil
}

func (f *Isolated524) Close() {
	if f == nil {
		return
	}
	if f.client != nil {
		_ = f.client.Close()
	}
	if f.process != nil {
		_ = f.process.Kill()
		<-f.done
		f.process = nil
	}
	if f.dir != "" {
		_ = os.RemoveAll(f.dir)
		f.dir = ""
	}
}

func NewIsolated524(snap domain.AuthSnapshot) (_ *Isolated524, resultErr error) {
	bad := errors.New("isolated 524 fixture unavailable")
	if os.Getenv("SWITCHYARD_ORY_ISOLATED") != "1" || os.Geteuid() != 1000 {
		return nil, bad
	}
	marker := os.Getenv("SWITCHYARD_ORY_MARKER")
	if !regexp.MustCompile(`^[0-9a-f]{48}$`).MatchString(marker) {
		return nil, bad
	}
	fi, e := os.Lstat("/switchyard-ory-test-marker")
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 {
		return nil, bad
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 1000 {
		return nil, bad
	}
	m, e := os.ReadFile("/switchyard-ory-test-marker")
	if e != nil || string(m) != marker {
		return nil, bad
	}
	if _, e = os.Stat("/.dockerenv"); e != nil {
		return nil, bad
	}
	p, e := os.ReadFile("/proc/1/comm")
	if e != nil || strings.TrimSpace(string(p)) != "postgres" {
		return nil, bad
	}
	interfaces, e := net.Interfaces()
	if e != nil || len(interfaces) != 1 || interfaces[0].Name != "lo" || interfaces[0].Flags&net.FlagLoopback == 0 {
		return nil, bad
	}
	fd, e := unix.Open("/switchyard-icsm524-etcd", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, bad
	}
	file := os.NewFile(uintptr(fd), "etcd")
	defer file.Close()
	info, e := file.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Size() > 64<<20 {
		return nil, bad
	}
	data, e := io.ReadAll(io.LimitReader(file, (64<<20)+1))
	if e != nil || len(data) > 64<<20 {
		return nil, bad
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != "b185e71ff67f3f35661fea57967bca11225b3e6268288fccae0cf5d23aecf8c8" {
		return nil, bad
	}
	dir, e := os.MkdirTemp("/tmp", "sw524-")
	if e != nil {
		return nil, bad
	}
	f := &Isolated524{dir: dir}
	defer func() {
		if resultErr != nil {
			f.Close()
		}
	}()
	path := filepath.Join(dir, "etcd")
	out, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0700)
	if e != nil {
		return nil, bad
	}
	_, we := out.Write(data)
	ce := out.Close()
	if we != nil || ce != nil {
		return nil, bad
	}
	sock := filepath.Join(dir, "etcd.sock")
	peer := "http://127.0.0.1:0"
	cmd := exec.Command(path, "--name=isolated", "--data-dir="+filepath.Join(dir, "data"), "--listen-client-urls=unix://"+sock, "--advertise-client-urls=http://127.0.0.1:0", "--listen-peer-urls="+peer, "--initial-advertise-peer-urls="+peer, "--initial-cluster=isolated="+peer, "--initial-cluster-state=new", "--initial-cluster-token=icsm524-isolated", "--log-level=error")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if e = cmd.Start(); e != nil {
		return nil, bad
	}
	f.process = cmd.Process
	f.done = make(chan error, 1)
	go func() { f.done <- cmd.Wait() }()
	f.client, e = clientv3.New(clientv3.Config{Endpoints: []string{"http://127.0.0.1:1"}, DialTimeout: time.Second, DialOptions: []grpc.DialOption{grpc.WithChainUnaryInterceptor(f.interceptConcurrent), grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	})}})
	if e != nil {
		return nil, bad
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for {
		_, e = f.client.Get(ctx, "/__ready")
		if e == nil {
			break
		}
		select {
		case <-ctx.Done():
			return nil, bad
		case <-time.After(50 * time.Millisecond):
		}
	}
	root := "/icsm-524-fresh"
	fence := domain.AuthFence{TenantID: "tenant-a", AuthorityEpoch: "fixture-epoch", Generation: 1, Phase: domain.AuthFenceActive, Snapshot: snap}
	keys := keysFor(root, controller.AtomicCommit{TenantID: "tenant-a"}, 0, "unused")
	encoded, e := json.Marshal(fence)
	if e != nil {
		return nil, bad
	}
	tx, e := f.client.Txn(ctx).Then(clientv3.OpPut(keys.fence, string(encoded)), clientv3.OpPut(keys.epoch, fence.AuthorityEpoch)).Commit()
	if e != nil {
		return nil, bad
	}
	rev := uint64(tx.Header.Revision)
	f.Store = &Store{client: f.client, root: root}
	f.Grant = controller.CommitAuthorization{Fence: domain.ObservedAuthFence{Fence: fence, Revision: rev}, Epoch: domain.TrustedAuthEpoch{TenantID: "tenant-a", Epoch: fence.AuthorityEpoch, Revision: rev}}
	return f, nil
}

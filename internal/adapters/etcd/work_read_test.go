package etcd

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.etcd.io/etcd/api/v3/etcdserverpb"
	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func readWorkRequest(tenant, resource, work string, grant controller.CommitAuthorization) controller.AtomicWorkRead {
	return controller.AtomicWorkRead{TenantID: tenant, ResourceID: resource, WorkID: work, AuthorizationFence: domain.AuthFencePreconditions{TenantID: tenant, AuthorityEpoch: grant.Epoch.Epoch, FenceRevision: grant.Fence.Revision, EpochRevision: grant.Epoch.Revision}}
}
func TestWorkReadClosedWithoutSandbox(t *testing.T) {
	for _, s := range []*Store{nil, {}, {root: "/test"}} {
		got, found, err := s.LookupWork(context.Background(), controller.AtomicWorkRead{})
		if got != (controller.WorkRecord{}) || found || !errors.Is(err, ErrIndependentEpochRequired) {
			t.Fatal("unconfigured store accepted")
		}
	}
}
func TestIsolatedEtcdWorkReadScopeAndHistory(t *testing.T) {
	var watch atomic.Bool
	var foreignReads atomic.Int32
	hook := func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoke grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		if txn, ok := req.(*etcdserverpb.TxnRequest); ok && method == "/etcdserverpb.KV/Txn" && watch.Load() {
			for _, op := range txn.Success {
				if read := op.GetRequestRange(); read != nil && (strings.Contains(string(read.Key), "/audit/") || strings.Contains(string(read.Key), "/versions/")) {
					foreignReads.Add(1)
				}
			}
		}
		return invoke(ctx, method, req, reply, cc, opts...)
	}
	client := sandboxEtcd(t, hook)
	root := "/switchyard-work-read"
	store := &Store{client: client, root: root, sandbox: true}
	grantA, grantB := seedGrant(t, client, root, "a"), seedGrant(t, client, root, "b")
	service := serviceFor(t, store, map[string]controller.CommitAuthorization{"a": grantA, "b": grantB})
	first, err := submitBounded(service, commitRequest("a", "p", "key-1", "v1"))
	if err != nil {
		t.Fatal(err)
	}
	updated := commitRequest("a", "p", "key-2", "v2")
	updated.Precondition = controller.UpdateRevision
	updated.ExpectedRevision = 1
	second, err := submitBounded(service, updated)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, result := range []controller.CommitResult{first, second} {
		req := readWorkRequest("a", "p", result.WorkID, grantA)
		got, found, err := store.LookupWork(ctx, req)
		if err != nil || !found || got != (controller.WorkRecord{TenantID: "a", ResourceID: "p", WorkID: result.WorkID, Revision: result.Revision}) {
			t.Fatalf("authorized work: %+v %t %v", got, found, err)
		}
		req.ResourceID = "other"
		watch.Store(true)
		got, found, err = store.LookupWork(ctx, req)
		watch.Store(false)
		if !errors.Is(err, controller.ErrOutcomeUnknown) || found || got != (controller.WorkRecord{}) || foreignReads.Load() != 0 {
			t.Fatal("cross-resource existence disclosed")
		}
		req = readWorkRequest("b", "p", result.WorkID, grantB)
		got, found, err = store.LookupWork(ctx, req)
		if !errors.Is(err, controller.ErrOutcomeUnknown) || found || got != (controller.WorkRecord{}) {
			t.Fatal("cross-tenant work disclosed")
		}
	}
	for _, mode := range []string{"audit", "version"} {
		resource := "foreign-" + mode
		result, err := submitBounded(service, commitRequest("a", resource, "key-"+mode, "v"))
		if err != nil {
			t.Fatal(err)
		}
		foreign := keysFor(root, controller.AtomicCommit{TenantID: "a", ResourceID: resource}, result.Revision, result.WorkID)
		key := foreign.audit
		if mode == "version" {
			key = foreign.version
		}
		if _, err = client.Put(ctx, key, `{"bad":true}`); err != nil {
			t.Fatal(err)
		}
		watch.Store(true)
		got, found, err := store.LookupWork(ctx, readWorkRequest("a", "p", result.WorkID, grantA))
		watch.Store(false)
		if !errors.Is(err, controller.ErrOutcomeUnknown) || found || got != (controller.WorkRecord{}) || foreignReads.Load() != 0 {
			t.Fatal("foreign corrupt work leaked or foreign history was read")
		}
	}
	miss := readWorkRequest("a", "p", makeWorkID("a", "nonexistent"), grantA)
	if got, found, err := store.LookupWork(ctx, miss); !errors.Is(err, controller.ErrOutcomeUnknown) || found || got != (controller.WorkRecord{}) {
		t.Fatal("missing work did not yield unknown")
	}
	invalid := readWorkRequest("a", "p", first.WorkID, grantA)
	invalid.AuthorizationFence.TenantID = "b"
	if got, found, err := store.LookupWork(ctx, invalid); !errors.Is(err, controller.ErrAuthorizationChanged) || found || got != (controller.WorkRecord{}) {
		t.Fatal("cross-tenant fence accepted")
	}
	// Unknown and present work produce the same authorization failure after
	// the fence changes; neither its existence nor contents are returned.
	keys := keysFor(root, controller.AtomicCommit{TenantID: "a"}, 0, "unused")
	if _, err = client.Put(ctx, keys.epoch, "changed"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{first.WorkID, miss.WorkID} {
		req := readWorkRequest("a", "p", id, grantA)
		got, found, err := store.LookupWork(ctx, req)
		if !errors.Is(err, controller.ErrAuthorizationChanged) || found || got != (controller.WorkRecord{}) {
			t.Fatal("closed fence exposed existence")
		}
	}
}
func TestIsolatedEtcdWorkReadCorruptHistory(t *testing.T) {
	client := sandboxEtcd(t)
	root := "/switchyard-work-corrupt"
	store := &Store{client: client, root: root, sandbox: true}
	grant := seedGrant(t, client, root, "a")
	service := serviceFor(t, store, map[string]controller.CommitAuthorization{"a": grant})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, tc := range []struct {
		name   string
		mutate func(commitKeys) error
	}{
		{"missing audit", func(k commitKeys) error { _, e := client.Delete(ctx, k.audit); return e }},
		{"missing work", func(k commitKeys) error { _, e := client.Delete(ctx, k.work); return e }},
		{"missing work and audit", func(k commitKeys) error {
			_, e := client.Txn(ctx).Then(clientv3.OpDelete(k.work), clientv3.OpDelete(k.audit)).Commit()
			return e
		}},
		{"missing version", func(k commitKeys) error { _, e := client.Delete(ctx, k.version); return e }},
		{"bad audit", func(k commitKeys) error { _, e := client.Put(ctx, k.audit, `{"bad":true}`); return e }},
		{"rewritten work", func(k commitKeys) error {
			r, e := client.Get(ctx, k.work)
			if e != nil || len(r.Kvs) != 1 {
				return errors.New("fixture read failed")
			}
			_, e = client.Put(ctx, k.work, string(r.Kvs[0].Value))
			return e
		}},
		{"rewritten version", func(k commitKeys) error {
			r, e := client.Get(ctx, k.version)
			if e != nil || len(r.Kvs) != 1 {
				return errors.New("fixture read failed")
			}
			_, e = client.Put(ctx, k.version, string(r.Kvs[0].Value))
			return e
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resource := "r-" + tc.name
			result, e := submitBounded(service, commitRequest("a", resource, "key-"+tc.name, "v"))
			if e != nil {
				t.Fatal(e)
			}
			keys := keysFor(root, controller.AtomicCommit{TenantID: "a", ResourceID: resource}, result.Revision, result.WorkID)
			if e = tc.mutate(keys); e != nil {
				t.Fatal(e)
			}
			got, found, e := store.LookupWork(ctx, readWorkRequest("a", resource, result.WorkID, grant))
			if !errors.Is(e, controller.ErrOutcomeUnknown) || found || got != (controller.WorkRecord{}) {
				t.Fatal("corrupt history accepted")
			}
		})
	}
}
func TestIsolatedEtcdWorkReadInterleavingFailsClosed(t *testing.T) {
	for _, mode := range []string{"work-rewrite", "fence-change"} {
		t.Run(mode, func(t *testing.T) {
			var client *clientv3.Client
			var armed atomic.Bool
			var intercepted atomic.Bool
			var target commitKeys
			hook := func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoke grpc.UnaryInvoker, opts ...grpc.CallOption) error {
				txn, ok := req.(*etcdserverpb.TxnRequest)
				if ok && method == "/etcdserverpb.KV/Txn" && armed.Load() {
					pinned := false
					for _, cmp := range txn.Compare {
						if string(cmp.Key) == target.work && cmp.Target == etcdserverpb.Compare_MOD {
							pinned = true
						}
					}
					if pinned && intercepted.CompareAndSwap(false, true) {
						var err error
						if mode == "work-rewrite" {
							r, e := client.Get(ctx, target.work)
							if e != nil || len(r.Kvs) != 1 {
								return errors.New("fixture read failed")
							}
							_, err = client.Put(ctx, target.work, string(r.Kvs[0].Value))
						} else {
							_, err = client.Put(ctx, target.epoch, "changed")
						}
						if err != nil {
							return err
						}
					}
				}
				return invoke(ctx, method, req, reply, cc, opts...)
			}
			client = sandboxEtcd(t, hook)
			root := "/switchyard-work-race"
			store := &Store{client: client, root: root, sandbox: true}
			grant := seedGrant(t, client, root, "a")
			service := serviceFor(t, store, map[string]controller.CommitAuthorization{"a": grant})
			result, err := submitBounded(service, commitRequest("a", "p", "key", "v"))
			if err != nil {
				t.Fatal(err)
			}
			target = keysFor(root, controller.AtomicCommit{TenantID: "a", ResourceID: "p"}, result.Revision, result.WorkID)
			armed.Store(true)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			got, found, err := store.LookupWork(ctx, readWorkRequest("a", "p", result.WorkID, grant))
			want := controller.ErrOutcomeUnknown
			if mode == "fence-change" {
				want = controller.ErrAuthorizationChanged
			}
			if !intercepted.Load() || !errors.Is(err, want) || found || got != (controller.WorkRecord{}) {
				t.Fatalf("interleaving was not closed: %v", err)
			}
		})
	}
}

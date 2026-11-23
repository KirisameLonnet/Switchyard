package etcd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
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

func intentReadRequest(tenant, resource string, grant controller.CommitAuthorization) controller.AtomicIntentRead {
	return controller.AtomicIntentRead{TenantID: tenant, ResourceID: resource, AuthorizationFence: domain.AuthFencePreconditions{TenantID: tenant, AuthorityEpoch: grant.Epoch.Epoch, FenceRevision: grant.Fence.Revision, EpochRevision: grant.Epoch.Revision}}
}
func zeroIntent(r controller.CurrentIntentRecord) bool {
	return reflect.DeepEqual(r, controller.CurrentIntentRecord{})
}
func TestIntentReadProductionClosed(t *testing.T) {
	for _, s := range []*Store{nil, {}, {root: "/test"}} {
		r, found, err := s.LookupCurrentIntent(context.Background(), controller.AtomicIntentRead{})
		if !zeroIntent(r) || found || !errors.Is(err, ErrIndependentEpochRequired) {
			t.Fatal("unconfigured store accepted")
		}
	}
}
func TestIsolatedEtcdIntentReadScopeAndHistory(t *testing.T) {
	client := sandboxEtcd(t)
	root := "/switchyard-intent-read"
	store := &Store{client: client, root: root, sandbox: true}
	grantA, grantB := seedGrant(t, client, root, "a"), seedGrant(t, client, root, "b")
	service := serviceFor(t, store, map[string]controller.CommitAuthorization{"a": grantA, "b": grantB})
	initial := commitRequest("a", "p", "key-1", "v1")
	if _, err := submitBounded(service, initial); err != nil {
		t.Fatal(err)
	}
	update := commitRequest("a", "p", "key-2", "v2")
	update.Precondition = controller.UpdateRevision
	update.ExpectedRevision = 1
	if _, err := submitBounded(service, update); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	query := intentReadRequest("a", "p", grantA)
	result, found, err := store.LookupCurrentIntent(ctx, query)
	sum := sha256.Sum256(update.Content)
	if err != nil || !found || result.TenantID != "a" || result.ResourceID != "p" || result.Revision != 2 || result.Digest != hex.EncodeToString(sum[:]) || !bytes.Equal(result.Content, update.Content) {
		t.Fatal("valid current intent failed")
	}
	result.Content[0] ^= 1
	again, found, err := store.LookupCurrentIntent(ctx, query)
	if err != nil || !found || !bytes.Equal(again.Content, update.Content) {
		t.Fatal("returned content aliases stored result")
	}
	for _, q := range []controller.AtomicIntentRead{intentReadRequest("a", "other", grantA), intentReadRequest("b", "p", grantB)} {
		result, found, err := store.LookupCurrentIntent(ctx, q)
		if !errors.Is(err, controller.ErrOutcomeUnknown) || found || !zeroIntent(result) {
			t.Fatal("missing or foreign scope disclosed")
		}
	}
	invalid := query
	invalid.AuthorizationFence.TenantID = "b"
	if r, found, err := store.LookupCurrentIntent(ctx, invalid); !errors.Is(err, controller.ErrAuthorizationChanged) || found || !zeroIntent(r) {
		t.Fatal("foreign fence accepted")
	}
	keys := keysFor(root, controller.AtomicCommit{TenantID: "a"}, 0, "unused")
	if _, err = client.Put(ctx, keys.epoch, "changed"); err != nil {
		t.Fatal(err)
	}
	for _, resource := range []string{"p", "other"} {
		q := intentReadRequest("a", resource, grantA)
		r, found, err := store.LookupCurrentIntent(ctx, q)
		if !errors.Is(err, controller.ErrAuthorizationChanged) || found || !zeroIntent(r) {
			t.Fatal("closed fence leaked data or existence")
		}
	}
}
func TestIsolatedEtcdIntentReadCorruption(t *testing.T) {
	client := sandboxEtcd(t)
	root := "/switchyard-intent-corrupt"
	store := &Store{client: client, root: root, sandbox: true}
	grant := seedGrant(t, client, root, "a")
	service := serviceFor(t, store, map[string]controller.CommitAuthorization{"a": grant})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, tc := range []struct {
		name   string
		mutate func(commitKeys) error
	}{
		{"missing current", func(k commitKeys) error { _, e := client.Delete(ctx, k.current); return e }},
		{"missing identity", func(k commitKeys) error { _, e := client.Delete(ctx, k.identity); return e }},
		{"missing version", func(k commitKeys) error { _, e := client.Delete(ctx, k.version); return e }},
		{"missing work", func(k commitKeys) error { _, e := client.Delete(ctx, k.work); return e }},
		{"missing audit", func(k commitKeys) error { _, e := client.Delete(ctx, k.audit); return e }},
		{"bad current", func(k commitKeys) error { _, e := client.Put(ctx, k.current, `{"bad":true}`); return e }},
		{"rewritten identity", func(k commitKeys) error {
			r, e := client.Get(ctx, k.identity)
			if e != nil || len(r.Kvs) != 1 {
				return errors.New("fixture read failed")
			}
			_, e = client.Put(ctx, k.identity, string(r.Kvs[0].Value))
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
			result, err := submitBounded(service, commitRequest("a", resource, "key-"+tc.name, "v"))
			if err != nil {
				t.Fatal(err)
			}
			keys := keysFor(root, controller.AtomicCommit{TenantID: "a", ResourceID: resource}, result.Revision, result.WorkID)
			if err = tc.mutate(keys); err != nil {
				t.Fatal(err)
			}
			got, found, err := store.LookupCurrentIntent(ctx, intentReadRequest("a", resource, grant))
			if !errors.Is(err, controller.ErrOutcomeUnknown) || found || !zeroIntent(got) {
				t.Fatal("corrupted intent accepted")
			}
		})
	}
	// Current revision two still requires the immutable first history linked
	// to identity; removing that earlier work cannot be masked by a valid head.
	original, err := submitBounded(service, commitRequest("a", "historical", "history-one", "v1"))
	if err != nil {
		t.Fatal(err)
	}
	next := commitRequest("a", "historical", "history-two", "v2")
	next.Precondition = controller.UpdateRevision
	next.ExpectedRevision = 1
	if _, err = submitBounded(service, next); err != nil {
		t.Fatal(err)
	}
	first := keysFor(root, controller.AtomicCommit{TenantID: "a", ResourceID: "historical"}, 1, original.WorkID)
	if _, err = client.Delete(ctx, first.work); err != nil {
		t.Fatal(err)
	}
	if got, found, err := store.LookupCurrentIntent(ctx, intentReadRequest("a", "historical", grant)); !errors.Is(err, controller.ErrOutcomeUnknown) || found || !zeroIntent(got) {
		t.Fatal("missing first history accepted")
	}
}
func TestIsolatedEtcdIntentReadInterleaving(t *testing.T) {
	for _, mode := range []string{"current-rewrite", "identity-rewrite", "work-rewrite", "fence-change"} {
		t.Run(mode, func(t *testing.T) {
			var client *clientv3.Client
			var armed, intercepted atomic.Bool
			var target commitKeys
			hook := func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoke grpc.UnaryInvoker, opts ...grpc.CallOption) error {
				txn, ok := req.(*etcdserverpb.TxnRequest)
				if ok && method == "/etcdserverpb.KV/Txn" && armed.Load() {
					pinned := false
					for _, cmp := range txn.Compare {
						key := target.current
						if mode == "work-rewrite" {
							key = target.work
						}
						if string(cmp.Key) == key && cmp.Target == etcdserverpb.Compare_MOD {
							pinned = true
						}
					}
					if pinned && intercepted.CompareAndSwap(false, true) {
						key := target.current
						if mode == "identity-rewrite" {
							key = target.identity
						}
						if mode == "work-rewrite" {
							key = target.work
						}
						if mode == "fence-change" {
							key = target.epoch
						}
						value := "changed"
						if mode != "fence-change" {
							r, e := client.Get(ctx, key)
							if e != nil || len(r.Kvs) != 1 {
								return errors.New("fixture read failed")
							}
							value = string(r.Kvs[0].Value)
						}
						if _, err := client.Put(ctx, key, value); err != nil {
							return err
						}
					}
				}
				return invoke(ctx, method, req, reply, cc, opts...)
			}
			client = sandboxEtcd(t, hook)
			root := "/switchyard-intent-race"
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
			got, found, err := store.LookupCurrentIntent(ctx, intentReadRequest("a", "p", grant))
			want := controller.ErrOutcomeUnknown
			if mode == "fence-change" {
				want = controller.ErrAuthorizationChanged
			}
			if !intercepted.Load() || !errors.Is(err, want) || found || !zeroIntent(got) {
				t.Fatalf("interleaving did not fail closed: %v", err)
			}
		})
	}
}

func TestIsolatedEtcdIntentReadDoesNotReadForeignHistory(t *testing.T) {
	var armed atomic.Bool
	var forbiddenReads atomic.Int32
	hook := func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoke grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		if txn, ok := req.(*etcdserverpb.TxnRequest); ok && method == "/etcdserverpb.KV/Txn" && armed.Load() {
			for _, op := range txn.Success {
				if r := op.GetRequestRange(); r != nil && (strings.Contains(string(r.Key), "/audit/") || strings.Contains(string(r.Key), "/versions/")) {
					forbiddenReads.Add(1)
				}
			}
		}
		return invoke(ctx, method, req, reply, cc, opts...)
	}
	client := sandboxEtcd(t, hook)
	root := "/switchyard-intent-foreign"
	store := &Store{client: client, root: root, sandbox: true}
	grant := seedGrant(t, client, root, "a")
	service := serviceFor(t, store, map[string]controller.CommitAuthorization{"a": grant})
	foreign, err := submitBounded(service, commitRequest("a", "foreign", "foreign-key", "foreign"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, mode := range []string{"current", "identity"} {
		t.Run(mode, func(t *testing.T) {
			resource := "target-" + mode
			scope := controller.AtomicCommit{TenantID: "a", ResourceID: resource}
			keys := keysFor(root, scope, 0, "unused")
			workID := foreign.WorkID
			revision := uint64(1)
			if mode == "identity" {
				workID = makeWorkID("a", "synthetic-own-work")
				revision = 2
			}
			current := currentRecord{Revision: revision, Digest: strings.Repeat("a", 64), WorkID: workID}
			identity := identityRecord{TenantID: "a", ResourceID: resource, FirstWorkID: foreign.WorkID}
			currentJSON, _ := json.Marshal(current)
			identityJSON, _ := json.Marshal(identity)
			ops := []clientv3.Op{clientv3.OpPut(keys.current, string(currentJSON)), clientv3.OpPut(keys.identity, string(identityJSON))}
			if mode == "identity" {
				own := workRecord{TenantID: "a", ResourceID: resource, Revision: 2, WorkID: workID}
				encoded, _ := json.Marshal(own)
				ownKeys := keysFor(root, scope, 2, workID)
				ops = append(ops, clientv3.OpPut(ownKeys.work, string(encoded)))
			}
			if _, err := client.Txn(ctx).Then(ops...).Commit(); err != nil {
				t.Fatal(err)
			}
			armed.Store(true)
			got, found, err := store.LookupCurrentIntent(ctx, intentReadRequest("a", resource, grant))
			armed.Store(false)
			if !errors.Is(err, controller.ErrOutcomeUnknown) || found || !zeroIntent(got) || forbiddenReads.Load() != 0 {
				t.Fatal("foreign work led to history read or disclosure")
			}
		})
	}
}

package etcd

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func TestWriterFenceUsesIndependentAuthority(t *testing.T) {
	authority, primary := sandboxEtcd(t), sandboxEtcd(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	const root, tenant, key = "/switchyard-test", "tenant", "/recovery/head"
	clusterID := func(client *clientv3.Client) uint64 {
		t.Helper()
		res, err := client.Get(ctx, "/fixture")
		if err != nil || res.Header.ClusterId == 0 {
			t.Fatalf("get cluster ID: %v", err)
		}
		return res.Header.ClusterId
	}
	digest := func(data []byte) string {
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:])
	}
	put := func(client *clientv3.Client, key, value string) {
		t.Helper()
		if _, err := client.Put(ctx, key, value); err != nil {
			t.Fatal(err)
		}
	}
	publish := func(head WriterHead, issue bool) string {
		t.Helper()
		data, err := json.Marshal(head)
		if err != nil {
			t.Fatal(err)
		}
		sum := digest(data)
		if issue {
			epochKey := writerEpochKey(key, head.Epoch)
			res, err := authority.Txn(ctx).If(clientv3.Compare(clientv3.Version(epochKey), "=", 0)).
				Then(clientv3.OpPut(key, string(data)), clientv3.OpPut(epochKey, sum)).Commit()
			if err != nil || !res.Succeeded {
				t.Fatalf("issue fixture epoch: %v", err)
			}
		} else {
			put(authority, key, string(data))
		}
		return sum
	}
	open := func(epoch string, certificate tls.Certificate) (*WriterFence, error) {
		return NewWriterFence(ctx, authority, key, clusterID(authority), "authority", epoch, certificate, Timeouts{})
	}

	// The clusters are real etcd. This test uses fixture clients over private
	// Unix sockets. The served TLS configuration is exercised separately.
	writer := tls.Certificate{Certificate: [][]byte{[]byte("fixture-writer-certificate")}}
	stale := tls.Certificate{Certificate: [][]byte{[]byte("obsolete-writer-certificate")}}
	head := WriterHead{
		AuthorityID: "authority", Epoch: "epoch-1", Generation: 1, State: "active", IntentClusterID: clusterID(primary),
		IntentServerKeys: []string{strings.Repeat("a", 64)}, WriterCertificates: []string{digest(writer.Certificate[0])},
	}
	mirror := publish(head, true)
	if _, err := open(head.Epoch, stale); !errors.Is(err, ErrWriterClosed) {
		t.Fatalf("unregistered writer accepted: %v", err)
	}
	fence, err := open(head.Epoch, writer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewFencedCommitStore(ctx, primary, root, fence, Timeouts{}); !errors.Is(err, ErrWriterClosed) {
		t.Fatalf("unmirrored authority opened: %v", err)
	}
	put(primary, writerHeadKey(root), mirror)
	store, err := NewFencedCommitStore(ctx, primary, root, fence, Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	grant := seedGrant(t, primary, root, tenant)
	request := atomicRequest(commitRequest(tenant, "policy", "key", "egress"), grant)
	want, err := store.CommitIntent(ctx, request)
	if err != nil || want.Revision != 1 {
		t.Fatalf("active writer could not commit: %+v, %v", want, err)
	}
	if replay, found, err := store.LookupReplay(ctx, request); err != nil || !found || replay != want {
		t.Fatalf("active writer could not replay: %+v, %t, %v", replay, found, err)
	}
	put(primary, writerHeadKey(root), "maintenance")
	if replay, found, err := store.LookupReplay(ctx, request); found || replay != (controller.CommitResult{}) || err == nil {
		t.Fatalf("local maintenance leaked replay: %+v, %t, %v", replay, found, err)
	}
	put(primary, writerHeadKey(root), mirror)

	// Even if old business state is still reachable, the independent
	// maintenance head closes existing writers immediately.
	maintenance, err := LoadWriterMaintenance(ctx, authority, key, clusterID(authority), "authority", head.Epoch, Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	if err := maintenance.Enter(ctx, authority, root); !errors.Is(err, ErrWriterClosed) {
		t.Fatalf("maintenance accepted the wrong business cluster: %v", err)
	}
	if replay, found, err := store.LookupReplay(ctx, request); found || replay != (controller.CommitResult{}) || err == nil {
		t.Fatalf("independent maintenance leaked replay before the local seal: %+v, %t, %v", replay, found, err)
	}
	maintenance, err = LoadWriterMaintenance(ctx, authority, key, clusterID(authority), "authority", head.Epoch, Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	if err := maintenance.Enter(ctx, primary, root); err != nil {
		t.Fatalf("maintenance could not be resumed: %v", err)
	}
	closed, err := primary.Get(ctx, writerHeadKey(root))
	if err != nil || len(closed.Kvs) != 1 || string(closed.Kvs[0].Value) != "maintenance:"+mirror {
		t.Fatalf("maintenance did not seal the original primary: %v", err)
	}
	rejected := atomicRequest(commitRequest(tenant, "other-policy", "another-key", "egress"), grant)
	if got, err := store.CommitIntent(ctx, rejected); err == nil || got != (controller.CommitResult{}) {
		t.Fatalf("old writer committed in maintenance: %+v, %v", got, err)
	}
	keys := keysFor(root, rejected, 1, makeWorkID(tenant, rejected.IdempotencyKey))
	if proof, err := primary.Get(ctx, keys.current); err != nil || len(proof.Kvs) != 0 {
		t.Fatalf("rejected request changed business state: %v", err)
	}
	if _, err := open(head.Epoch, writer); !errors.Is(err, ErrWriterClosed) {
		t.Fatalf("maintenance accepted a restarted writer: %v", err)
	}
	// Replaying the byte-identical old independent value cannot reopen a
	// process already bound to its original revision.
	publish(head, false)
	if err := fence.check(ctx); !errors.Is(err, ErrWriterClosed) {
		t.Fatalf("old writer accepted a rewritten authority head: %v", err)
	}
	if _, err := open("epoch-1", writer); !errors.Is(err, ErrWriterClosed) {
		t.Fatalf("a restarted writer accepted a retired epoch: %v", err)
	}

	unbound := head
	unbound.Epoch, unbound.Generation = "epoch-missing-kratos", 2
	unbound.WriterCertificates = []string{digest(stale.Certificate[0])}
	put(primary, writerHeadKey(root), publish(unbound, true))
	if _, err := open(unbound.Epoch, stale); !errors.Is(err, ErrWriterClosed) {
		t.Fatalf("successor without a bound Kratos peer opened: %v", err)
	}
	head.Epoch, head.Generation = "epoch-2", 2
	head.WriterCertificates = []string{digest(stale.Certificate[0])}
	head.KratosServerKeys = []string{strings.Repeat("b", 64)}
	head.IdentityOrigin = &domain.IdentityOrigin{PrincipalBinding: "fixture",
		Product: domain.IdentityDatabase{ClusterID: "10", Database: "product", Schema: "switchyard_identity"},
		Kratos:  domain.IdentityDatabase{ClusterID: "11", Database: "kratos", Schema: "public"}}
	put(primary, writerHeadKey(root), publish(head, true))
	if _, err := open("epoch-1", writer); !errors.Is(err, ErrWriterClosed) {
		t.Fatalf("old writer config accepted a new epoch: %v", err)
	}
	next, err := open("epoch-2", stale)
	if err != nil {
		t.Fatal(err)
	}
	newStore, err := NewFencedCommitStore(ctx, primary, root, next, Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := newStore.ReadFence(ctx, tenant); !errors.Is(err, controller.ErrAuthorizationUnknown) {
		t.Fatalf("restored old tenant fence appeared active: %v", err)
	}
	if err := authority.Close(); err != nil {
		t.Fatal(err)
	}
	unavailable, done := context.WithTimeout(ctx, 150*time.Millisecond)
	defer done()
	if err := next.check(unavailable); !errors.Is(err, ErrWriterClosed) {
		t.Fatalf("lost independent connection left the writer active: %v", err)
	}
}

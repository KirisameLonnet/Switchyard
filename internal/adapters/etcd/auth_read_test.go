package etcd

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/auth/authorizer"
	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/policy"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func TestAuthorizationFactsAtFenceRevision(t *testing.T) {
	client := sandboxEtcd(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	const root = "/auth-test"
	const tenant = "tenant"
	commit := commitpolicy.Snapshot{Schema: commitpolicy.SnapshotSchema, Tenant: tenant, Version: "v1", Complete: true,
		Grants: []commitpolicy.Grant{{Actor: "actor", Resource: "policy", Operation: commitpolicy.OperationCommitIntent}}}
	read := policy.Snapshot{Tenant: tenant, Version: "v1", Complete: true,
		Grants: []policy.Grant{{Actor: "actor", Resource: "policy", Operation: controller.IntentReadOperation}}}
	descriptor, err := authorizer.DescribeSnapshot(1, commit, read)
	if err != nil {
		t.Fatal(err)
	}
	fence := domain.AuthFence{TenantID: tenant, AuthorityEpoch: "epoch-1", Generation: 1, Phase: domain.AuthFenceActive, Snapshot: descriptor}
	keys := keysFor(root, controller.AtomicCommit{TenantID: tenant}, 0, "")
	snapshots := root + "/tenants/" + component(tenant) + "/auth/snapshots/"
	encode := func(value any) string {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	write := func(ops ...clientv3.Op) {
		t.Helper()
		if _, err := client.Txn(ctx).Then(ops...).Commit(); err != nil {
			t.Fatal(err)
		}
	}
	write(clientv3.OpPut(keys.fence, encode(fence)), clientv3.OpPut(keys.epoch, fence.AuthorityEpoch),
		clientv3.OpPut(snapshots+"commit-intent", encode(commit)), clientv3.OpPut(snapshots+"inventory-read", encode(read)))
	store, err := NewCommitStore(client, root)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := authorizer.New(store)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := auth.AuthorizeIntentRead(ctx, "actor", tenant, "policy")
	if err != nil {
		t.Fatal(err)
	}
	preconditions, err := controller.CheckActiveAuthFence(grant.Fence, grant.Epoch)
	if err != nil {
		t.Fatal(err)
	}
	// An etcd update may legitimately rewrite the fence at a new revision.
	write(clientv3.OpPut(keys.fence, encode(fence)))
	if _, _, err := store.ReadSnapshot(ctx, preconditions); !errors.Is(err, controller.ErrAuthorizationUnknown) {
		t.Fatalf("stale fence revision read a snapshot: %v", err)
	}
	refreshed, err := auth.AuthorizeCommit(ctx, "actor", tenant, "policy")
	if err != nil || refreshed.Fence.Revision <= grant.Fence.Revision {
		t.Fatalf("revised fence did not authorize: %+v, %v", refreshed, err)
	}
	write(clientv3.OpPut(keys.fence, encode(fence)), clientv3.OpPut(snapshots+"inventory-read", "{"))
	if got, err := auth.AuthorizeCommit(ctx, "actor", tenant, "policy"); got != (controller.CommitAuthorization{}) || !errors.Is(err, controller.ErrAuthorizationUnknown) {
		t.Fatalf("malformed read snapshot returned %+v, %v", got, err)
	}
}

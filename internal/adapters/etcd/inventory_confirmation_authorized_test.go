package etcd

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	clientv3 "go.etcd.io/etcd/client/v3"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/policy"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func TestAuthorizedConfirmationChecksRevocationBeforeWriteAndReplay(t *testing.T) {
	f := newInventoryAuthorityFixture(t)
	commit := commitpolicy.Snapshot{Schema: commitpolicy.MutationSnapshotSchema, Tenant: f.scope.TenantID, Version: "v1", Complete: true, Grants: []commitpolicy.Grant{{Actor: "actor", Resource: f.scope.NodeID, Operation: domain.AuthOperationInventoryConfirm}}}
	read := policy.Snapshot{Tenant: f.scope.TenantID, Version: "v1", Complete: true, Grants: []policy.Grant{}}
	descriptor, err := authorizer.DescribeSnapshot(1, commit, read)
	if err != nil {
		t.Fatal(err)
	}
	fence := domain.AuthFence{TenantID: f.scope.TenantID, AuthorityEpoch: f.head.Epoch, Generation: 1, Phase: domain.AuthFenceActive, Snapshot: descriptor}
	keys := keysFor(f.root, controller.AtomicCommit{TenantID: f.scope.TenantID}, 0, "")
	encode := func(value any) string {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	prefix := f.root + "/tenants/" + component(f.scope.TenantID) + "/auth/snapshots/"
	if _, err := f.primary.Txn(f.ctx).Then(clientv3.OpPut(keys.fence, encode(fence)), clientv3.OpPut(keys.epoch, f.head.Epoch), clientv3.OpPut(prefix+"commit-intent", encode(commit)), clientv3.OpPut(prefix+"inventory-read", encode(read))).Commit(); err != nil {
		t.Fatal(err)
	}
	auth, _ := authorizer.New(f.store)
	o := f.observation(t, uuid.NewString(), "", 1, time.Now().UTC()).Observation
	o.Snapshot.NativeVersion = "fixture Linux v1"
	o.SnapshotHash = hashInventorySnapshot(t, o.Snapshot)
	proof := f.sign(t, o)
	if err := f.store.RecordInventoryObservation(f.ctx, f.scope.NodeRecoveryScope, proof); err != nil {
		t.Fatal(err)
	}
	request := domain.InventoryConfirmationRequest{Reference: domain.InventoryInterfaceReference{Scope: f.scope, Source: f.source, InterfaceID: o.Snapshot.Interfaces[0].InterfaceID}, OperationID: "explicit", ObservationSHA256: digestBytes([]byte(encode(proof)))}
	grant, err := auth.AuthorizeInterfaceConfirmation(f.ctx, "actor", request.Reference)
	if err != nil {
		t.Fatal(err)
	}
	conditions, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, domain.AuthUseRequest{TenantID: f.scope.TenantID, ActorID: "actor", ResourceID: f.scope.NodeID, Operation: domain.AuthOperationInventoryConfirm}, grant.Decision)
	if err != nil {
		t.Fatal(err)
	}
	record, err := f.store.ConfirmAuthorizedInventoryInterface(f.ctx, request, "actor", conditions)
	if err != nil || record.ActorID != "actor" {
		t.Fatalf("authorized confirmation: %+v %v", record, err)
	}
	if _, err := f.primary.Put(f.ctx, keys.fence, encode(fence)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.ConfirmAuthorizedInventoryInterface(f.ctx, request, "actor", conditions); !errors.Is(err, controller.ErrAuthorizationChanged) {
		t.Fatalf("old grant read historical outcome: %v", err)
	}
	request.OperationID = "new-after-revocation"
	request.ExpectedRevision = 1
	if _, err := f.store.ConfirmAuthorizedInventoryInterface(f.ctx, request, "actor", conditions); !errors.Is(err, controller.ErrAuthorizationChanged) {
		t.Fatalf("old grant wrote a new confirmation: %v", err)
	}
	current, err := f.store.LookupOperatorInventoryInterfaceIdentity(f.ctx, request.Reference)
	if err != nil || current.Confirmation.Revision != 1 {
		t.Fatalf("denied action changed revision: %+v %v", current, err)
	}
}

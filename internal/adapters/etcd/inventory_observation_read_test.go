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

func TestInventoryReadPinsAuthorizedRevisionAndNativeCursor(t *testing.T) {
	f := newInventoryAuthorityFixture(t)
	commit := commitpolicy.Snapshot{Schema: commitpolicy.SnapshotSchema, Tenant: f.scope.TenantID, Version: "v1", Complete: true, Grants: []commitpolicy.Grant{}}
	read := policy.Snapshot{Tenant: f.scope.TenantID, Version: "v1", Complete: true, Grants: []policy.Grant{
		{Actor: "actor", Resource: f.scope.NodeID, Operation: domain.AuthOperationInventoryObservationRead},
		{Actor: "subject-only", Resource: f.scope.NodeID, Operation: domain.AuthOperationInventoryRead}}}
	descriptor, err := authorizer.DescribeSnapshot(1, commit, read)
	if err != nil {
		t.Fatal(err)
	}
	fence := domain.AuthFence{TenantID: f.scope.TenantID, AuthorityEpoch: f.head.Epoch, Generation: 1, Phase: domain.AuthFenceActive, Snapshot: descriptor}
	keys := keysFor(f.root, controller.AtomicCommit{TenantID: f.scope.TenantID}, 0, "")
	prefix := f.root + "/tenants/" + component(f.scope.TenantID) + "/auth/snapshots/"
	encode := func(value any) string {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	if _, err := f.primary.Txn(f.ctx).Then(clientv3.OpPut(keys.fence, encode(fence)), clientv3.OpPut(keys.epoch, f.head.Epoch),
		clientv3.OpPut(prefix+"commit-intent", encode(commit)), clientv3.OpPut(prefix+"inventory-read", encode(read))).Commit(); err != nil {
		t.Fatal(err)
	}
	auth, err := authorizer.New(f.store)
	if err != nil {
		t.Fatal(err)
	}
	for _, actor := range []string{"subject-only", "unassigned"} {
		if _, err := auth.AuthorizeInventoryObservationRead(f.ctx, actor, f.scope.TenantID, f.scope.NodeID); !errors.Is(err, controller.ErrForbidden) {
			t.Fatalf("implicit observation grant for %s: %v", actor, err)
		}
	}
	grant, err := auth.AuthorizeInventoryObservationRead(f.ctx, "actor", f.scope.TenantID, f.scope.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	use := domain.AuthUseRequest{TenantID: f.scope.TenantID, ActorID: "actor", ResourceID: f.scope.NodeID, Operation: domain.AuthOperationInventoryObservationRead}
	conditions, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, use, grant.Decision)
	if err != nil {
		t.Fatal(err)
	}
	proof := f.observation(t, uuid.NewString(), "", 1, time.Now().UTC())
	if err := f.store.RecordInventoryObservation(f.ctx, f.scope.NodeRecoveryScope, proof); err != nil {
		t.Fatal(err)
	}
	view, err := f.store.LookupAuthorizedInventoryObservation(f.ctx, f.scope, f.source, "actor", conditions)
	if err != nil || view.Freshness != domain.InventoryFresh || view.LastObservation.Signature != proof.Signature {
		t.Fatalf("authorized native view: %+v %v", view, err)
	}
	cursor, err := f.store.LookupNodeInventoryCursor(f.ctx, f.scope, f.source)
	if err != nil || cursor.NodeBootID != proof.Observation.BootID || cursor.LastObservation.Signature != proof.Signature {
		t.Fatalf("own node cursor: %+v %v", cursor, err)
	}
	other := f.scope
	other.IngressPointID = "other-point"
	cursor, err = f.store.LookupNodeInventoryCursor(f.ctx, other, f.source)
	if err != nil || cursor.NodeBootID != proof.Observation.BootID || cursor.LastObservation != nil {
		t.Fatalf("point cursor leaked another source: %+v %v", cursor, err)
	}
	// A replacement fence revision invalidates the previously authorized read,
	// even when its visible JSON has not changed.
	if _, err := f.primary.Put(f.ctx, keys.fence, encode(fence)); err != nil {
		t.Fatal(err)
	}
	if view, err := f.store.LookupAuthorizedInventoryObservation(f.ctx, f.scope, f.source, "actor", conditions); !errors.Is(err, controller.ErrAuthorizationChanged) || view.LastObservation != nil {
		t.Fatalf("old authorization survived revision change: %+v %v", view, err)
	}
}

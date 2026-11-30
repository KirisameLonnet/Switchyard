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

func TestInventoryCatalogReadsAtomicRangesAndCurrentAuthorization(t *testing.T) {
	f := newInventoryAuthorityFixture(t)
	queries := []domain.InventoryCatalogQuery{{TenantID: f.scope.TenantID, Kind: domain.InventoryCatalogNodes}, {TenantID: f.scope.TenantID, NodeID: f.scope.NodeID, Kind: domain.InventoryCatalogInterfaces}, {TenantID: f.scope.TenantID, NodeID: f.scope.NodeID, Kind: domain.InventoryCatalogSubjects}, {TenantID: f.scope.TenantID, ResourceID: "resource", Kind: domain.InventoryCatalogEgresses}}
	commit := commitpolicy.Snapshot{Schema: commitpolicy.SnapshotSchema, Tenant: f.scope.TenantID, Version: "v1", Complete: true, Grants: []commitpolicy.Grant{}}
	read := policy.Snapshot{Tenant: f.scope.TenantID, Version: "v1", Complete: true, Grants: []policy.Grant{{Actor: "point-only", Resource: f.scope.NodeID, Operation: domain.AuthOperationInventoryObservationRead}}}
	for _, q := range queries {
		read.Grants = append(read.Grants, policy.Grant{Actor: "actor", Resource: q.AuthorizationResource(), Operation: q.Operation()})
	}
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
	auth, err := authorizer.New(f.store)
	if err != nil {
		t.Fatal(err)
	}
	conditions := func(q domain.InventoryCatalogQuery) domain.AuthFencePreconditions {
		t.Helper()
		if _, err := auth.AuthorizeInventoryCatalog(f.ctx, "point-only", q); !errors.Is(err, controller.ErrForbidden) {
			t.Fatalf("point read implies list: %v", err)
		}
		grant, err := auth.AuthorizeInventoryCatalog(f.ctx, "actor", q)
		if err != nil {
			t.Fatal(err)
		}
		use := domain.AuthUseRequest{TenantID: q.TenantID, ActorID: "actor", ResourceID: q.AuthorizationResource(), Operation: q.Operation()}
		p, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, use, grant.Decision)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	load := func(q domain.InventoryCatalogQuery) domain.InventoryCatalogView {
		t.Helper()
		view, err := f.store.ListInventoryCatalog(f.ctx, q, "actor", conditions(q))
		if err != nil {
			t.Fatal(err)
		}
		return view
	}
	if view := load(queries[0]); !view.Complete || len(view.Nodes) != 1 || view.Nodes[0] != f.scope.NodeRecoveryScope {
		t.Fatalf("nodes: %+v", view)
	}
	if view := load(queries[1]); view.Complete || len(view.Observations) != 0 {
		t.Fatal("unobserved range presented as complete")
	}
	if view := load(queries[3]); view.Complete || view.InputGeneration != 0 {
		t.Fatal("missing capability input presented as known")
	}
	proof := f.observation(t, uuid.NewString(), "", 1, time.Now().UTC())
	if err := f.store.RecordInventoryObservation(f.ctx, f.scope.NodeRecoveryScope, proof); err != nil {
		t.Fatal(err)
	}
	other := proof.Observation
	other.Scope.IngressPointID = "other-point"
	otherProof := f.sign(t, other)
	if err := f.store.RecordInventoryObservation(f.ctx, f.scope.NodeRecoveryScope, otherProof); err != nil {
		t.Fatal(err)
	}
	view := load(queries[1])
	if !view.Complete || len(view.Observations) != 2 {
		t.Fatalf("source/point ranges merged: %+v", view)
	}
	for _, observation := range view.Observations {
		if observation.Freshness != domain.InventoryFresh || observation.LastObservation.Observation.SnapshotHash != proof.Observation.SnapshotHash {
			t.Fatal("lost original proof")
		}
	}
	q := queries[1]
	q.NamespaceID = "not-observed"
	if view := load(q); view.Complete || len(view.Observations) != 0 {
		t.Fatal("namespace filter leaked other scope")
	}
	emptyAlias := ""
	for _, role := range []IngressSubjectRegistration{{TenantID: f.scope.TenantID, NodeID: f.scope.NodeID, IngressPointID: "lan", SubjectID: "role-a", Alias: &emptyAlias}, {TenantID: f.scope.TenantID, NodeID: f.scope.NodeID, IngressPointID: "other-point", SubjectID: "role-b"}, {TenantID: f.scope.TenantID, NodeID: "other-node", IngressPointID: "lan", SubjectID: "hidden"}} {
		if err := f.store.RegisterIngressSubject(f.ctx, []byte(encode(role))); err != nil {
			t.Fatal(err)
		}
	}
	view = load(queries[2])
	if !view.Complete || len(view.Subjects) != 2 {
		t.Fatalf("roles: %+v", view)
	}
	q = queries[2]
	q.IngressPointID = "lan"
	view = load(q)
	if len(view.Subjects) != 1 || view.Subjects[0].SubjectID != "role-a" || view.Subjects[0].Alias == nil {
		t.Fatalf("point filter or alias lost: %+v", view)
	}
	// Corrupt histories must fail the whole result, including on a filtered read.
	_, reservation := ingressSubjectKeys(f.root, f.scope.TenantID, "hidden")
	if _, err := f.primary.Delete(f.ctx, reservation); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.ListInventoryCatalog(f.ctx, q, "actor", conditions(q)); err == nil {
		t.Fatal("torn registration was silently omitted")
	}
	stream := inventoryKeys(f.root, f.scope, f.source)
	if _, err := f.primary.Delete(f.ctx, stream.watermark); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.ListInventoryCatalog(f.ctx, queries[1], "actor", conditions(queries[1])); err == nil {
		t.Fatal("torn source returned partial success")
	}
	pinned := conditions(queries[0])
	if _, err := f.primary.Put(f.ctx, keys.fence, encode(fence)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.ListInventoryCatalog(f.ctx, queries[0], "actor", pinned); !errors.Is(err, controller.ErrAuthorizationChanged) {
		t.Fatalf("old permission revision survived: %v", err)
	}
}

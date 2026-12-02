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

func TestInventoryEgressAliasesRequireScopedLeaseAndCurrentNativePath(t *testing.T) {
	f := newInventoryAuthorityFixture(t)
	encode := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	input, candidate := egressTargetSourceFixture(t, f.scope.NodeID, f.scope.NamespaceID)
	if err := f.store.RegisterCompilationInputs(f.ctx, encode(input)); err != nil {
		t.Fatal(err)
	}
	o := f.observation(t, uuid.NewString(), "", 1, time.Now()).Observation
	o.Snapshot.NativeVersion = "test Linux kernel"
	iface := &o.Snapshot.Interfaces[0]
	iface.NativeName = candidate.NativeInterface
	path := domain.InventoryEgressPath{Family: candidate.Family, NativeDevice: candidate.NativeInterface, Gateway: candidate.Gateway, RoutingTable: 254}
	iface.EgressPaths = []domain.InventoryEgressPath{path}
	ref := domain.InventoryInterfaceReference{Scope: o.Scope, Source: o.Source, InterfaceID: iface.InterfaceID}
	recordObservation := func() string {
		t.Helper()
		o.SnapshotHash = hashInventorySnapshot(t, o.Snapshot)
		o.ObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
		proof := f.sign(t, o)
		if err := f.store.RecordInventoryObservation(f.ctx, f.scope.NodeRecoveryScope, proof); err != nil {
			t.Fatal(err)
		}
		o.Sequence++
		return digestBytes(encode(proof))
	}
	observed := recordObservation()
	conf := domain.InventoryConfirmationRequest{Reference: ref, OperationID: "egress-alias", ObservationSHA256: observed}
	if _, err := f.store.ConfirmInventoryInterface(f.ctx, encode(conf)); err != nil {
		t.Fatal(err)
	}
	const owner, reader = "owner", "catalog-reader"
	tenant := f.scope.TenantID
	selection := domain.InventoryEgressSelection{Interface: ref, ObservationSHA256: observed, ConfirmationRevision: 1, PathIDs: []string{path.ObservationID(ref)}}
	create := domain.CreateEgressRegistration{TenantID: tenant, OperationID: "register", Name: "宿舍出口", Selection: selection}
	duplicate := create
	duplicate.OperationID, duplicate.Name = "duplicate", "另一个名字"
	resource := create.ResourceID(owner)

	c := commitpolicy.Snapshot{Schema: commitpolicy.MutationSnapshotSchema, Tenant: tenant, Version: "egress-alias-test", Complete: true,
		Grants: []commitpolicy.Grant{{Actor: owner, Resource: tenant, Operation: domain.AuthOperationTenantManage}}}
	r := policy.Snapshot{Tenant: tenant, Version: c.Version, Complete: true, Grants: []policy.Grant{
		{Actor: owner, Resource: resource, Operation: controller.IntentReadOperation},
		{Actor: owner, Resource: duplicate.ResourceID(owner), Operation: controller.IntentReadOperation},
		{Actor: owner, Resource: f.scope.NodeID, Operation: domain.AuthOperationInventoryObservationRead},
		{Actor: owner, Resource: input.ResourceID, Operation: domain.AuthOperationInventoryEgressList},
		{Actor: reader, Resource: input.ResourceID, Operation: domain.AuthOperationInventoryEgressList},
	}}
	descriptor, err := authorizer.DescribeSnapshot(1, c, r)
	if err != nil {
		t.Fatal(err)
	}
	authRecord := domain.AuthFence{TenantID: tenant, AuthorityEpoch: f.head.Epoch, Generation: 1, Phase: domain.AuthFenceActive, Snapshot: descriptor}
	keys := keysFor(f.root, controller.AtomicCommit{TenantID: tenant}, 0, "")
	prefix := f.root + "/tenants/" + component(tenant) + "/auth/snapshots/"
	if _, err := f.primary.Txn(f.ctx).Then(clientv3.OpPut(keys.fence, string(encode(authRecord))), clientv3.OpPut(keys.epoch, f.head.Epoch),
		clientv3.OpPut(prefix+"commit-intent", string(encode(c))), clientv3.OpPut(prefix+"inventory-read", string(encode(r)))).Commit(); err != nil {
		t.Fatal(err)
	}
	auth, err := authorizer.New(f.store)
	if err != nil {
		t.Fatal(err)
	}
	writeGrant, err := auth.AuthorizeTenantManage(f.ctx, owner, tenant)
	if err != nil {
		t.Fatal(err)
	}
	writeFence, err := controller.AuthorizeFenceUse(writeGrant.Fence, writeGrant.Epoch,
		domain.AuthUseRequest{TenantID: tenant, ActorID: owner, ResourceID: tenant, Operation: domain.AuthOperationTenantManage}, writeGrant.Decision)
	if err != nil {
		t.Fatal(err)
	}
	created, err := f.store.ReserveEgressRegistration(f.ctx, owner, writeFence, create, true)
	if err != nil {
		t.Fatal(err)
	}
	duplicate.Selection.ObservationSHA256 = recordObservation()
	query := domain.InventoryCatalogQuery{Kind: domain.InventoryCatalogEgresses, TenantID: tenant, ResourceID: input.ResourceID}
	read := func(actor, alias string) {
		t.Helper()
		grant, err := auth.AuthorizeInventoryCatalog(f.ctx, actor, query)
		if err != nil {
			t.Fatal(err)
		}
		fence, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch,
			domain.AuthUseRequest{TenantID: tenant, ActorID: actor, ResourceID: input.ResourceID, Operation: domain.AuthOperationInventoryEgressList}, grant.Decision)
		if err != nil {
			t.Fatal(err)
		}
		access, err := auth.ConsoleAccess(f.ctx, actor, tenant)
		if err != nil {
			t.Fatal(err)
		}
		result, err := f.store.ListEgressCatalogWithRegistrations(f.ctx, query, actor, fence, access)
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range result.Egresses {
			if row.NodeID != candidate.NodeID || row.EgressID != candidate.EgressID {
				continue
			}
			if row.RegisteredEgressAlias != alias || row.LeaseID != candidate.LeaseID {
				t.Fatalf("alias or exact lease mismatch: %+v", row)
			}
			if alias != "" && (row.RegisteredEgressID != created.EgressID || row.RegisteredEgressRevision != 1) {
				t.Fatalf("alias lacks registered identity: %+v", row)
			}
			return
		}
		t.Fatal("registered metadata changed the frozen candidate identity")
	}

	read(owner, create.Name) // A newer observation of the same route still matches.
	read(reader, "")
	if _, err := f.store.ReserveEgressRegistration(f.ctx, owner, writeFence, duplicate, true); err != nil {
		t.Fatal(err)
	}
	read(owner, "")
	if _, err := f.store.UpdateEgressRegistration(f.ctx, owner, writeFence, domain.UpdateEgressRegistration{
		TenantID: tenant, ResourceID: duplicate.ResourceID(owner), ExpectedRevision: 1, Archive: true}); err != nil {
		t.Fatal(err)
	}
	draft := domain.PolicyPackageCreate{TenantID: tenant, OperationID: "archive-reference", Name: "引用已归档出口"}
	content := encode(map[string]any{"schemaVersion": "switchyard.intent.v1", "tenantId": tenant,
		"defaultAction": map[string]string{"kind": "route", "egress": domain.RegisteredEgressID(tenant, owner, duplicate.OperationID)},
		"rules":         []string{}, "addressGroups": []string{}})
	if _, err := f.store.ReservePolicyPackageDraft(f.ctx, owner, writeFence, draft, content); !errors.Is(err, domain.ErrEgressRegistrationArchived) {
		t.Fatalf("a newly saved draft was allowed to reference an archived egress: %v", err)
	}
	read(owner, create.Name)
	iface.EgressPaths[0].RoutingTable = 99
	recordObservation()
	read(owner, "")
}

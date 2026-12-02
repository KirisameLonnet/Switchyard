package etcd

import (
	"bytes"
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

func TestObservedClientRegistrationFencesWriteAndReplay(t *testing.T) {
	f := newInventoryAuthorityFixture(t)
	tenant, node := f.scope.TenantID, f.scope.NodeID
	const policyScope = "an-auditable-policy"
	commit := commitpolicy.Snapshot{Schema: commitpolicy.MutationSnapshotSchema, Tenant: tenant, Version: "test", Complete: true,
		Grants: []commitpolicy.Grant{{Actor: "operator", Resource: node, Operation: domain.AuthOperationInventoryRegisterClient},
			{Actor: "operator", Resource: node, Operation: domain.AuthOperationInventoryRenameSubject}}}
	read := policy.Snapshot{Tenant: tenant, Version: "test", Complete: true,
		Grants: []policy.Grant{{Actor: "operator", Resource: node, Operation: domain.AuthOperationInventorySubjectList},
			{Actor: "operator", Resource: node, Operation: domain.AuthOperationAuditList},
			{Actor: "operator", Resource: node, Operation: domain.AuthOperationAuditGet},
			{Actor: "operator", Resource: policyScope, Operation: domain.AuthOperationAuditList}}}
	descriptor, err := authorizer.DescribeSnapshot(1, commit, read)
	if err != nil {
		t.Fatal(err)
	}
	keys := keysFor(f.root, controller.AtomicCommit{TenantID: tenant}, 0, "")
	fence := domain.AuthFence{TenantID: tenant, AuthorityEpoch: f.head.Epoch, Generation: 1, Phase: domain.AuthFenceActive, Snapshot: descriptor}
	encode := func(value any) string {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	prefix := f.root + "/tenants/" + component(tenant) + "/auth/snapshots/"
	if _, err := f.primary.Txn(f.ctx).Then(clientv3.OpPut(keys.fence, encode(fence)), clientv3.OpPut(keys.epoch, f.head.Epoch),
		clientv3.OpPut(prefix+"commit-intent", encode(commit)), clientv3.OpPut(prefix+"inventory-read", encode(read))).Commit(); err != nil {
		t.Fatal(err)
	}
	recordAttempt := func(resource string) domain.AuditEvent {
		t.Helper()
		var initial uint64
		event := domain.AuditEvent{TenantID: tenant, ResourceID: resource, ActorID: "operator", RequestID: "declined-change",
			RequestDigest: digestBytes([]byte(resource)), CandidateDigest: digestBytes([]byte("invalid-candidate")),
			Mutation: domain.AuditIntent, Result: domain.AuditRejected, BaselineRevision: &initial, Fault: &domain.AuditFault{Code: "invalid-request"}}
		event.ID = domain.AuditAttemptID(event)
		if err := f.store.RecordAuditAttempt(f.ctx, event); err != nil {
			t.Fatal(err)
		}
		return event
	}
	older := recordAttempt(policyScope)
	o := f.observation(t, uuid.NewString(), "", 1, time.Now().UTC()).Observation
	device := domain.InventoryClient{InterfaceID: o.Snapshot.Interfaces[0].InterfaceID, Kind: "lan", LocalKey: "02:00:00:00:00:01",
		Addresses: []string{"192.0.2.3/32"}, Sources: []string{"dhcp-v4"}, Visibility: domain.SubjectIndividual, State: "observed"}
	device.CandidateID = domain.InventoryClientFingerprint(f.scope, f.source, device)
	o.Snapshot.Clients = &domain.InventoryClientCensus{SchemaVersion: domain.NativeClientCensusVersion, Complete: true,
		Interfaces: []string{device.InterfaceID}, Coverage: []string{"dhcp-v4"}, Clients: []domain.InventoryClient{device}}
	o.SnapshotHash = hashInventorySnapshot(t, o.Snapshot)
	proof := f.sign(t, o)
	if err := f.store.RecordInventoryObservation(f.ctx, f.scope.NodeRecoveryScope, proof); err != nil {
		t.Fatal(err)
	}
	req := domain.RegisterInventoryClient{Scope: f.scope, Alias: "Laptop", OperationID: uuid.NewString(),
		Discovery: domain.InventoryClientRegistration{NamespaceID: f.scope.NamespaceID, Source: f.source,
			CandidateID: device.CandidateID, ObservationDigest: digestBytes([]byte(encode(proof)))}}
	auth, err := authorizer.New(f.store)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := auth.AuthorizeClientRegistration(f.ctx, "operator", req)
	if err != nil {
		t.Fatal(err)
	}
	pins, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, domain.AuthUseRequest{TenantID: tenant, ActorID: "operator", ResourceID: node,
		Operation: domain.AuthOperationInventoryRegisterClient}, grant.Decision)
	if err != nil {
		t.Fatal(err)
	}
	first, err := f.store.RegisterObservedClient(f.ctx, req, "operator", pins)
	if err != nil || first.SubjectID == device.CandidateID || first.IngressPointID != f.scope.IngressPointID {
		t.Fatalf("registration: %+v %v", first, err)
	}
	recordAttempt("a-private-policy")
	audit, err := controller.NewAuditQueryService(f.store, auth)
	if err != nil {
		t.Fatal(err)
	}
	across := controller.AuditScope{TenantID: tenant, ActorID: "operator"}
	registered, cursor, err := audit.Search(f.ctx, across, domain.AuditFilters{}, 1, "")
	if err != nil || len(registered) != 1 || cursor == "" || registered[0].Mutation != domain.AuditClientRegistration || registered[0].SubjectID != first.SubjectID ||
		registered[0].NodeID != node || registered[0].WorkID != "" || registered[0].OccurredAt == "" {
		t.Fatalf("unfiltered audit must show the newest authorized registration only: %+v %q %v", registered, cursor, err)
	}
	prior, end, err := audit.Search(f.ctx, across, domain.AuditFilters{}, 1, cursor)
	if err != nil || len(prior) != 1 || prior[0].ID != older.ID || end != "" || prior[0].OccurredAt == "" {
		t.Fatalf("older authorized audit from another resource: %+v %q %v", prior, end, err)
	}
	if _, _, err := audit.Search(f.ctx, across, domain.AuditFilters{NodeID: node}, 1, cursor); !errors.Is(err, controller.ErrAuditCursorChanged) {
		t.Fatalf("audit cursor was usable under another filter: %v", err)
	}
	start, err := time.Parse(time.RFC3339Nano, registered[0].OccurredAt)
	if err != nil {
		t.Fatal(err)
	}
	filtered, _, err := audit.Search(f.ctx, across, domain.AuditFilters{NodeID: node, SubjectID: first.SubjectID, ActorID: "operator",
		From: start, To: start.Add(time.Second), Result: domain.AuditCommitted}, 1, "")
	if err != nil || len(filtered) != 1 || filtered[0].ID != registered[0].ID {
		t.Fatalf("filtered audit did not resolve the exact registration: %+v %v", filtered, err)
	}
	policyEvents, _, err := audit.Search(f.ctx, across, domain.AuditFilters{PolicyResourceID: policyScope, Result: domain.AuditRejected}, 2, "")
	if err != nil || len(policyEvents) != 1 || policyEvents[0].ID != older.ID {
		t.Fatalf("policy and result filtering: %+v %v", policyEvents, err)
	}
	detail, err := audit.Get(f.ctx, controller.AuditScope{TenantID: tenant, ActorID: "operator", ResourceID: node}, registered[0].ID)
	if err != nil || detail.ID != registered[0].ID || detail.WorkID != "" {
		t.Fatalf("registration event detail: %+v %v", detail, err)
	}
	registrationKey, _ := ingressSubjectKeys(f.root, tenant, first.SubjectID)
	registrationRows, err := f.primary.Txn(f.ctx).Then(clientv3.OpGet(registrationKey),
		clientv3.OpGet(auditResourcePrefix(f.root, tenant, node)+detail.ID), clientv3.OpGet(auditProjectionKey(f.root, tenant, detail.ID))).Commit()
	if err != nil {
		t.Fatal(err)
	}
	registeredRecords, err := transactionReads(registrationRows.Responses, 3)
	if err != nil || registeredRecords[0] == nil || registeredRecords[1] == nil || registeredRecords[2] == nil ||
		registeredRecords[0].CreateRevision != registeredRecords[1].CreateRevision || registeredRecords[0].CreateRevision != registeredRecords[2].CreateRevision {
		t.Fatalf("registration, audit and projection were not persisted together: %v", err)
	}
	o.Sequence++
	o.ObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
	if err := f.store.RecordInventoryObservation(f.ctx, f.scope.NodeRecoveryScope, f.sign(t, o)); err != nil {
		t.Fatal(err)
	}
	replay, err := f.store.RegisterObservedClient(f.ctx, req, "operator", pins)
	if err != nil || replay.SubjectID != first.SubjectID {
		t.Fatalf("exact replay after observation replacement: %+v %v", replay, err)
	}
	changed := req
	changed.Alias = "Other laptop"
	if _, err := f.store.RegisterObservedClient(f.ctx, changed, "operator", pins); !errors.Is(err, ErrIngressSubjectConflict) {
		t.Fatalf("operation reused with another alias: %v", err)
	}
	changed.OperationID = uuid.NewString()
	if _, err := f.store.RegisterObservedClient(f.ctx, changed, "operator", pins); !errors.Is(err, ErrIngressSubjectConflict) {
		t.Fatalf("one candidate registered twice: %v", err)
	}
	original, err := f.primary.Get(f.ctx, registrationKey)
	if err != nil || len(original.Kvs) != 1 {
		t.Fatalf("read original proof: %v", err)
	}
	rename := domain.UpdateIngressSubjectAlias{TenantID: tenant, NodeID: node, SubjectID: first.SubjectID,
		Alias: "Office laptop", OperationID: uuid.NewString()}
	renameGrant, err := auth.AuthorizeIngressSubjectAlias(f.ctx, "operator", rename)
	if err != nil {
		t.Fatal(err)
	}
	renamePins, err := controller.AuthorizeFenceUse(renameGrant.Fence, renameGrant.Epoch, domain.AuthUseRequest{TenantID: tenant,
		ActorID: "operator", ResourceID: node, Operation: domain.AuthOperationInventoryRenameSubject}, renameGrant.Decision)
	if err != nil {
		t.Fatal(err)
	}
	if updated, err := f.store.UpdateIngressSubjectAlias(f.ctx, rename, "operator", renamePins); err != nil || updated.AliasRevision != 1 || *updated.Alias != rename.Alias {
		t.Fatalf("rename: %+v %v", updated, err)
	}
	cleared := rename
	cleared.Alias, cleared.ExpectedRevision, cleared.OperationID = "", 1, uuid.NewString()
	if updated, err := f.store.UpdateIngressSubjectAlias(f.ctx, cleared, "operator", renamePins); err != nil || updated.AliasRevision != 2 || updated.Alias == nil || *updated.Alias != "" {
		t.Fatalf("clear alias: %+v %v", updated, err)
	}
	if replay, err := f.store.UpdateIngressSubjectAlias(f.ctx, rename, "operator", renamePins); err != nil || replay.AliasRevision != 1 || *replay.Alias != rename.Alias {
		t.Fatalf("historical alias outcome: %+v %v", replay, err)
	}
	changedRename := rename
	changedRename.Alias = "Mismatch"
	if _, err := f.store.UpdateIngressSubjectAlias(f.ctx, changedRename, "operator", renamePins); !errors.Is(err, controller.ErrIdempotencyConflict) {
		t.Fatalf("changed rename reused its operation: %v", err)
	}
	changedRename.OperationID = uuid.NewString()
	if _, err := f.store.UpdateIngressSubjectAlias(f.ctx, changedRename, "operator", renamePins); !errors.Is(err, controller.ErrRevisionConflict) {
		t.Fatalf("stale rename accepted: %v", err)
	}
	changedRename.NodeID = "another-node"
	if _, err := auth.AuthorizeIngressSubjectAlias(f.ctx, "operator", changedRename); !errors.Is(err, controller.ErrForbidden) {
		t.Fatalf("rename authorization crossed a node: %v", err)
	}
	if replay, err := f.store.RegisterObservedClient(f.ctx, req, "operator", pins); err != nil || replay.Alias == nil || *replay.Alias != req.Alias {
		t.Fatalf("rename changed original registration outcome: %+v %v", replay, err)
	}
	unchanged, err := f.primary.Get(f.ctx, registrationKey)
	if err != nil || len(unchanged.Kvs) != 1 || !bytes.Equal(original.Kvs[0].Value, unchanged.Kvs[0].Value) || original.Kvs[0].ModRevision != unchanged.Kvs[0].ModRevision {
		t.Fatalf("registration proof was rewritten: %v", err)
	}
	query := domain.InventoryCatalogQuery{Kind: domain.InventoryCatalogSubjects, TenantID: tenant, NodeID: node, Search: "192.0.2.3"}
	catalogGrant, err := auth.AuthorizeInventoryCatalog(f.ctx, "operator", query)
	if err != nil {
		t.Fatal(err)
	}
	catalogPins, err := controller.AuthorizeFenceUse(catalogGrant.Fence, catalogGrant.Epoch, domain.AuthUseRequest{TenantID: tenant,
		ActorID: "operator", ResourceID: node, Operation: query.Operation()}, catalogGrant.Decision)
	if err != nil {
		t.Fatal(err)
	}
	view, err := f.store.ListInventoryCatalog(f.ctx, query, "operator", catalogPins)
	if err != nil || len(view.Subjects) != 1 || view.Subjects[0].AliasRevision != 2 || view.Subjects[0].Alias == nil || *view.Subjects[0].Alias != "" ||
		len(view.Subjects[0].ObservedAddresses) != 1 || view.Subjects[0].ObservedAddresses[0] != device.Addresses[0] {
		t.Fatalf("catalogue alias and associated address: %+v %v", view.Subjects, err)
	}
	if _, err := f.primary.Put(f.ctx, keys.fence, encode(fence)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.RegisterObservedClient(f.ctx, req, "operator", pins); !errors.Is(err, controller.ErrAuthorizationChanged) {
		t.Fatalf("old authorization returned a replay: %v", err)
	}
	if _, err := f.store.UpdateIngressSubjectAlias(f.ctx, rename, "operator", renamePins); !errors.Is(err, controller.ErrAuthorizationChanged) {
		t.Fatalf("old authorization returned an alias replay: %v", err)
	}
}

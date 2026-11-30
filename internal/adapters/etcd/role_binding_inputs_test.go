package etcd

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	clientv3 "go.etcd.io/etcd/client/v3"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func bindingInputFixture(t *testing.T, subject domain.RoleBindingSubject, ref domain.InventoryInterfaceReference, native, chain string) domain.CompilationInputs {
	t.Helper()
	resource := domain.RoleBindingResourceID(subject)
	snapshot := func(kind domain.SnapshotKind, value any) domain.Snapshot {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return domain.Snapshot{Kind: kind, Version: "fixture-v1", Digest: digestBytes(raw), Content: raw}
	}
	inventory := map[string]any{"schemaVersion": compiler.ScopedBlockInventorySchema, "complete": true, "scope": map[string]any{"schemaVersion": domain.LinuxBlockScopeVersion, "internetDestinations": []string{"0.0.0.0/0", "::/0"}, "internalDestinations": []string{}, "managementDestinations": []string{}},
		"ingress": []any{map[string]any{"tenantId": subject.TenantID, "subjectId": subject.SubjectID, "nodeId": subject.NodeID, "namespaceId": ref.Scope.NamespaceID, "interface": native, "sources": []string{"0.0.0.0/0", "::/0"}}}}
	capabilities := map[string]any{"schemaVersion": compiler.ScopedBlockCapabilitiesSchema, "nodes": []any{map[string]any{"nodeId": subject.NodeID, "namespaceId": ref.Scope.NamespaceID, "platform": "linux", "nftVersion": "1.1.7", "inetForward": true, "ownerTenant": subject.TenantID, "leaseId": resource, "table": "binding_table", "chain": chain, "baseDigest": strings.Repeat("a", 64)}}}
	return domain.CompilationInputs{TenantID: subject.TenantID, ResourceID: resource, Generation: 1, Inventory: snapshot(domain.SnapshotInventory, inventory), Capabilities: snapshot(domain.SnapshotCapabilities, capabilities), Sources: snapshot(domain.SnapshotSources, map[string]any{"schemaVersion": "switchyard.compile-rule-sources.v1", "tenantId": subject.TenantID, "sources": []string{}}),
		RoleBinding: &domain.RoleBindingAggregateAssignment{SchemaVersion: domain.RoleBindingAggregateAssignmentVersion, Subject: subject, Interface: ref, ConfirmationRevision: 1}}
}

func TestRoleBindingAggregateRegistrationPinsNativeFactsAndOwnership(t *testing.T) {
	f := newInventoryAuthorityFixture(t)
	encode := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	subject := domain.RoleBindingSubject{TenantID: f.scope.TenantID, NodeID: f.scope.NodeID, IngressPointID: f.scope.IngressPointID, SubjectID: "aggregate-role"}
	registerRole := func(s domain.RoleBindingSubject) {
		t.Helper()
		if err := f.store.RegisterIngressSubject(f.ctx, encode(IngressSubjectRegistration{TenantID: s.TenantID, NodeID: s.NodeID, IngressPointID: s.IngressPointID, SubjectID: s.SubjectID})); err != nil {
			t.Fatal(err)
		}
	}
	registerRole(subject)
	o := f.observation(t, uuid.NewString(), "", 1, time.Now().UTC().Add(-10*time.Second)).Observation
	o.Snapshot.NativeVersion = "fixture Linux v1"
	o.Snapshot.Visibility = domain.SubjectVisibilityUnknown
	o.Snapshot.Interfaces[0].Identity = domain.InventoryInterfaceUncertain
	publish := func(o domain.InventoryObservation) domain.SignedInventoryObservation {
		t.Helper()
		o.SnapshotHash = hashInventorySnapshot(t, o.Snapshot)
		proof := f.sign(t, o)
		if err := f.store.RecordInventoryObservation(f.ctx, o.Scope.NodeRecoveryScope, proof); err != nil {
			t.Fatal(err)
		}
		return proof
	}
	proof := publish(o)
	ref := domain.InventoryInterfaceReference{Scope: f.scope, Source: f.source, InterfaceID: o.Snapshot.Interfaces[0].InterfaceID}
	inputs := bindingInputFixture(t, subject, ref, "lan0", "role_a")
	register := func(inputs domain.CompilationInputs) error {
		return f.store.RegisterCompilationInputs(f.ctx, encode(inputs))
	}
	if err := register(inputs); !errors.Is(err, domain.ErrRoleBindingFacts) {
		t.Fatalf("unconfirmed identity accepted: %v", err)
	}
	confirm := func(ref domain.InventoryInterfaceReference, proof domain.SignedInventoryObservation, operation string) {
		t.Helper()
		if _, err := f.store.ConfirmInventoryInterface(f.ctx, encode(domain.InventoryConfirmationRequest{Reference: ref, OperationID: operation, ObservationSHA256: digestBytes(encode(proof))})); err != nil {
			t.Fatal(err)
		}
	}
	confirm(ref, proof, "aggregate-consent")
	if err := register(inputs); err != nil {
		t.Fatal(err)
	}
	facts, err := compiler.ReadLinuxAggregateBindingInputs(inputs)
	if err != nil {
		t.Fatal(err)
	}
	keys := keysFor(f.root, controller.AtomicCommit{TenantID: inputs.TenantID, ResourceID: inputs.ResourceID}, 0, "")
	stored, err := f.primary.Get(f.ctx, inputsKey(keys))
	if err != nil || len(stored.Kvs) != 1 {
		t.Fatalf("registered input: %v", err)
	}
	for _, key := range roleBindingNativeOwnerKeys(f.root, facts) {
		owner, err := f.primary.Get(f.ctx, key)
		if err != nil || len(owner.Kvs) != 1 || owner.Kvs[0].CreateRevision != stored.Kvs[0].ModRevision {
			t.Fatalf("ownership not atomic with inputs: %s %v", key, err)
		}
	}
	pins, err := f.store.pinRoleBindingInputs(f.ctx, inputs, inputs)
	if err != nil || len(pins.writes) != 0 {
		t.Fatalf("existing facts: %v", err)
	}
	o.Sequence++
	o.ObservedAt = time.Now().UTC().Add(-9 * time.Second).Format(time.RFC3339Nano)
	o.Snapshot.Interfaces[0].NativeName = "renamed0"
	publish(o)
	cas, err := f.primary.Txn(f.ctx).If(pins.conditions...).Then(clientv3.OpPut(f.root+"/stale-binding-marker", "invalid")).Commit()
	if err != nil || cas.Succeeded {
		t.Fatalf("native change bypassed pinned fact CAS: %v", err)
	}
	if err := register(inputs); err != nil {
		t.Fatalf("historical exact registration replay lost: %v", err)
	}
	next := inputs
	next.Generation++
	if err := register(next); !errors.Is(err, domain.ErrRoleBindingFacts) {
		t.Fatalf("old native name accepted in a new generation: %v", err)
	}
	o.Sequence++
	o.ObservedAt = time.Now().UTC().Add(-8 * time.Second).Format(time.RFC3339Nano)
	o.Snapshot.Interfaces[0].NativeName = "lan0"
	publish(o)
	other := subject
	other.SubjectID = "other-role"
	other.IngressPointID = "other-point"
	registerRole(other)
	otherObservation := o
	otherObservation.Scope.IngressPointID = other.IngressPointID
	otherObservation.Sequence = 1
	otherObservation.Snapshot.Interfaces = append([]domain.InventoryInterface(nil), o.Snapshot.Interfaces...)
	otherProof := publish(otherObservation)
	otherRef := ref
	otherRef.Scope = otherObservation.Scope
	confirm(otherRef, otherProof, "other-consent")
	otherInputs := bindingInputFixture(t, other, otherRef, "lan0", "role_b")
	if err := register(otherInputs); !errors.Is(err, domain.ErrRoleBindingFacts) {
		t.Fatalf("same native aggregate leased to another point: %v", err)
	}
	otherObservation.Sequence++
	otherObservation.ObservedAt = time.Now().UTC().Add(-7 * time.Second).Format(time.RFC3339Nano)
	otherObservation.Snapshot.Interfaces[0].NativeName = "lan1"
	publish(otherObservation)
	otherInputs = bindingInputFixture(t, other, otherRef, "lan1", "role_b")
	if err := register(otherInputs); err != nil {
		t.Fatalf("independent ingress aggregate rejected: %v", err)
	}
	// Existing ownership is durable provenance. Losing a reservation cannot
	// silently make that native object reusable in the next input generation.
	if _, err := f.primary.Delete(f.ctx, roleBindingNativeOwnerKeys(f.root, facts)[0]); err != nil {
		t.Fatal(err)
	}
	if err := register(next); !errors.Is(err, domain.ErrRoleBindingFacts) {
		t.Fatalf("missing old owner was silently repaired: %v", err)
	}
	current, err := f.primary.Get(f.ctx, inputsKey(keys))
	if err != nil || len(current.Kvs) != 1 || current.Kvs[0].ModRevision != stored.Kvs[0].ModRevision {
		t.Fatal("rejected generations changed current inputs")
	}
	t.Log("two real etcd authorities pinned role, explicit consent, signed native observation and durable chain/aggregate ownership in the input publication transaction")
}

func TestRoleBindingRemovalInputsKeepOwnershipAfterInterfaceDisappears(t *testing.T) {
	f := newInventoryAuthorityFixture(t)
	encode := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	subject := domain.RoleBindingSubject{TenantID: f.scope.TenantID, NodeID: f.scope.NodeID, IngressPointID: f.scope.IngressPointID, SubjectID: "removable-role"}
	if err := f.store.RegisterIngressSubject(f.ctx, encode(IngressSubjectRegistration{TenantID: subject.TenantID, NodeID: subject.NodeID, IngressPointID: subject.IngressPointID, SubjectID: subject.SubjectID})); err != nil {
		t.Fatal(err)
	}
	o := f.observation(t, uuid.NewString(), "", 1, time.Now().UTC().Add(-10*time.Second)).Observation
	o.Snapshot.NativeVersion = "fixture Linux v1"
	o.SnapshotHash = hashInventorySnapshot(t, o.Snapshot)
	proof := f.sign(t, o)
	if err := f.store.RecordInventoryObservation(f.ctx, f.scope.NodeRecoveryScope, proof); err != nil {
		t.Fatal(err)
	}
	ref := domain.InventoryInterfaceReference{Scope: f.scope, Source: f.source, InterfaceID: o.Snapshot.Interfaces[0].InterfaceID}
	if _, err := f.store.ConfirmInventoryInterface(f.ctx, encode(domain.InventoryConfirmationRequest{Reference: ref, OperationID: "source-consent", ObservationSHA256: digestBytes(encode(proof))})); err != nil {
		t.Fatal(err)
	}
	inputs := bindingInputFixture(t, subject, ref, "lan0", "role_chain")
	register := func(inputs domain.CompilationInputs) error {
		return f.store.RegisterCompilationInputs(f.ctx, encode(inputs))
	}
	if err := register(inputs); err != nil {
		t.Fatal(err)
	}
	migrated := inputs
	migrated.Generation++
	migrated.Capabilities.Content = bytes.Replace(migrated.Capabilities.Content, []byte("role_chain"), []byte("another_chain"), 1)
	migrated.Capabilities.Digest = digestBytes(migrated.Capabilities.Content)
	if err := register(migrated); !errors.Is(err, controller.ErrPlanRejected) {
		t.Fatalf("attachment moved without native migration: %v", err)
	}
	o.Sequence++
	o.ObservedAt = time.Now().UTC().Add(-9 * time.Second).Format(time.RFC3339Nano)
	o.Snapshot.Interfaces = []domain.InventoryInterface{}
	o.SnapshotHash = hashInventorySnapshot(t, o.Snapshot)
	if err := f.store.RecordInventoryObservation(f.ctx, f.scope.NodeRecoveryScope, f.sign(t, o)); err != nil {
		t.Fatal(err)
	}
	next := inputs
	next.Generation++
	if err := register(next); !errors.Is(err, domain.ErrRoleBindingFacts) {
		t.Fatalf("missing interface produced fresh managed inputs: %v", err)
	}
	next.RoleBindingRemovalOnly = true
	next.Capabilities.Content = bytes.Replace(next.Capabilities.Content, []byte(strings.Repeat("a", 64)), []byte(strings.Repeat("b", 64)), 1)
	next.Capabilities.Digest = digestBytes(next.Capabilities.Content)
	if err := register(next); err != nil {
		t.Fatalf("owned removal required a vanished source: %v", err)
	}
	pins, err := f.store.pinRoleBindingFacts(f.ctx, next, next, true)
	if err != nil || len(pins.writes) != 0 {
		t.Fatalf("removal facts lost existing ownership: %v", err)
	}
	facts, err := compiler.ReadLinuxAggregateBindingInputs(next)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.primary.Delete(f.ctx, roleBindingNativeOwnerKeys(f.root, facts)[0]); err != nil {
		t.Fatal(err)
	}
	result, err := f.primary.Txn(f.ctx).If(pins.conditions...).Then(clientv3.OpPut(f.root+"/unowned-removal-marker", "invalid")).Commit()
	if err != nil || result.Succeeded {
		t.Fatalf("removal ignored ownership loss: %v", err)
	}
	if _, err := f.store.pinRoleBindingFacts(f.ctx, next, next, true); !errors.Is(err, domain.ErrRoleBindingFacts) {
		t.Fatalf("missing owner accepted after source disappeared: %v", err)
	}
	t.Log("a vanished interface blocked managed use, while an explicit removal-only generation retained the fixed native attachment and durable owner CAS")
}

package compiler

import (
	"encoding/json"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func aggregateBindingInputs(t *testing.T) domain.CompilationInputs {
	t.Helper()
	snapshots := scopedBlockSnapshots(t)
	subject := domain.RoleBindingSubject{TenantID: "tenant-a", NodeID: "node-a", IngressPointID: "point-a", SubjectID: "subject-a"}
	resource := domain.RoleBindingResourceID(subject)
	ref := domain.InventoryInterfaceReference{Scope: domain.InventoryObservationScope{NodeRecoveryScope: domain.NodeRecoveryScope{TenantID: subject.TenantID, NodeID: subject.NodeID, NamespaceID: "namespace-a"}, IngressPointID: subject.IngressPointID}, Source: domain.InventorySource{Kind: domain.InventoryLinuxNetlink, NativeKey: "native"}, InterfaceID: "interface-a"}
	inputs := domain.CompilationInputs{TenantID: subject.TenantID, ResourceID: resource, Generation: 1, Inventory: snapshots[1], Capabilities: snapshots[2], Sources: snapshots[3], RoleBinding: &domain.RoleBindingAggregateAssignment{SchemaVersion: domain.RoleBindingAggregateAssignmentVersion, Subject: subject, Interface: ref, ConfirmationRevision: 1}}
	inputs.Inventory = snapshot(domain.SnapshotInventory, "inventory-1", strings.NewReplacer("192.0.2.2/32", "0.0.0.0/0", "2001:db8:1::2/128", "::/0").Replace(string(inputs.Inventory.Content)))
	inputs.Capabilities = snapshot(domain.SnapshotCapabilities, "capabilities-1", strings.Replace(string(inputs.Capabilities.Content), "lease-a", resource, 1))
	return inputs
}

func TestRoleBindingAggregateInputsRequireDedicatedWholeInterface(t *testing.T) {
	inputs := aggregateBindingInputs(t)
	facts, err := ReadLinuxAggregateBindingInputs(inputs)
	if err != nil || facts.Assignment.Subject != inputs.RoleBinding.Subject || facts.NativeInterface != "ingress" || facts.Lease.LeaseID != inputs.ResourceID || len(facts.Sources) != 2 {
		t.Fatalf("aggregate facts: %+v %v", facts, err)
	}
	for _, mutate := range []func(*domain.CompilationInputs){
		func(v *domain.CompilationInputs) { v.RoleBinding = nil },
		func(v *domain.CompilationInputs) { v.RoleBinding.ConfirmationRevision = 0 },
		func(v *domain.CompilationInputs) { v.RoleBinding.Subject.IngressPointID = "other-point" },
		func(v *domain.CompilationInputs) { v.RoleBinding.Interface.Scope.NamespaceID = "other-namespace" },
		func(v *domain.CompilationInputs) { v.RoleBinding.Interface.Source.Kind = domain.InventoryOpenWrtNetifd },
		func(v *domain.CompilationInputs) {
			v.Inventory = snapshot(v.Inventory.Kind, v.Inventory.Version, strings.Replace(string(v.Inventory.Content), `"sources":["0.0.0.0/0","::/0"]`, `"sources":["192.0.2.2/32","::/0"]`, 1))
		},
		func(v *domain.CompilationInputs) {
			v.Capabilities = snapshot(v.Capabilities.Kind, v.Capabilities.Version, strings.Replace(string(v.Capabilities.Content), v.ResourceID, "shared-lease", 1))
		},
		func(v *domain.CompilationInputs) {
			v.Capabilities = snapshot(v.Capabilities.Kind, v.Capabilities.Version, strings.Replace(string(v.Capabilities.Content), ScopedBlockCapabilitiesSchema, CapabilitiesCompileSchema, 1))
		},
		func(v *domain.CompilationInputs) { v.Sources.Digest = strings.Repeat("0", 64) },
	} {
		candidate := aggregateBindingInputs(t)
		mutate(&candidate)
		if _, err := ReadLinuxAggregateBindingInputs(candidate); err == nil {
			raw, _ := json.Marshal(candidate)
			t.Fatalf("invalid assignment accepted: %s", raw)
		}
	}
	legacy := inputs
	legacy.RoleBinding = nil
	raw, err := json.Marshal(legacy)
	if err != nil || strings.Contains(string(raw), `"roleBinding"`) {
		t.Fatalf("old input encoding changed: %s %v", raw, err)
	}
	legacy.ResourceID = "ordinary-policy"
	if err := ValidateCompilationRoleReservation(legacy); err == nil {
		t.Fatal("ordinary policy borrowed a reserved binding lease")
	}
}

package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"

	"switchyard/internal/domain"
)

// ValidateCompilationRoleReservation reserves typed resources and binding lease
// IDs across publication backends. It supplements each backend's strict
// capability validation; it never grants ownership or validates a schema.
func ValidateCompilationRoleReservation(inputs domain.CompilationInputs) error {
	if domain.IsObjectLibraryResourceID(inputs.ResourceID) || domain.IsEgressTargetResourceID(inputs.ResourceID) || domain.IsRoleBindingResourceID(inputs.ResourceID) != (inputs.RoleBinding != nil) || inputs.RoleBindingRemovalOnly && inputs.RoleBinding == nil {
		return ErrCompile
	}
	if len(inputs.Capabilities.Content) > MaxIntentSnapshotBytes {
		return ErrCompile
	}
	var value any
	if json.Unmarshal(inputs.Capabilities.Content, &value) != nil {
		return ErrCompile
	}
	var visit func(any, int) error
	visit = func(value any, depth int) error {
		if depth > 64 {
			return ErrCompile
		}
		switch item := value.(type) {
		case map[string]any:
			for key, child := range item {
				if lease, ok := child.(string); ok && (key == "leaseId" || key == "lease") && (domain.IsObjectLibraryResourceID(lease) || domain.IsEgressTargetResourceID(lease)) {
					return CompileDiagnostic{Code: "ownership-conflict", Field: "capabilities", Details: "a configuration resource cannot own a native lease"}
				}
				if lease, ok := child.(string); ok && (key == "leaseId" || key == "lease") && domain.IsRoleBindingResourceID(lease) && (inputs.RoleBinding == nil || inputs.ResourceID != lease) {
					return CompileDiagnostic{Code: "ownership-conflict", Field: "capabilities", Details: "a reserved binding lease cannot be published by another resource"}
				}
				if err := visit(child, depth+1); err != nil {
					return err
				}
			}
		case []any:
			for _, child := range item {
				if err := visit(child, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return visit(value, 0)
}

// LinuxAggregateBindingInputs is a projection of operator-owned frozen
// inputs, never a classification supplied by an untrusted binding request.
type LinuxAggregateBindingInputs struct {
	Assignment      domain.RoleBindingAggregateAssignment
	NativeInterface string
	Sources         []netip.Prefix
	AllowedScope    domain.LinuxBlockScope
	Lease           domain.LinuxBlockProgram
}

// ReadLinuxAggregateBindingInputs verifies the complete supported frozen
// shape. Callers must separately pin current signed observation, confirmation
// and role registration in their authority transaction. No native I/O occurs.
func ReadLinuxAggregateBindingInputs(inputs domain.CompilationInputs) (LinuxAggregateBindingInputs, error) {
	var empty LinuxAggregateBindingInputs
	if err := ValidateCompilationRoleReservation(inputs); err != nil {
		return empty, err
	}
	claim := inputs.RoleBinding
	if claim == nil || !claim.Valid() || inputs.TenantID != claim.Subject.TenantID || inputs.ResourceID != domain.RoleBindingResourceID(claim.Subject) || inputs.Generation == 0 || claim.Interface.Source.Kind != domain.InventoryLinuxNetlink {
		return empty, CompileDiagnostic{Code: "ambiguous-identity", Field: "compilationInputs.roleBinding", Details: "an exact Linux whole-interface aggregate assignment is required"}
	}
	for _, snapshot := range []domain.Snapshot{inputs.Inventory, inputs.Capabilities, inputs.Sources} {
		sum := sha256.Sum256(snapshot.Content)
		if len(snapshot.Content) == 0 || len(snapshot.Content) > MaxIntentSnapshotBytes || strings.TrimSpace(snapshot.Version) == "" || snapshot.Digest != hex.EncodeToString(sum[:]) {
			return empty, ErrCompile
		}
	}
	if inputs.Sources.Kind != domain.SnapshotSources {
		return empty, ErrCompile
	}
	if _, err := readCompileRuleSources(inputs.TenantID, inputs.Sources); err != nil {
		return empty, err
	}
	var inventory compileInventory
	var caps compileCapabilities
	if inputs.Inventory.Kind != domain.SnapshotInventory || inputs.Capabilities.Kind != domain.SnapshotCapabilities ||
		decodeBlockSnapshot(inputs.Inventory, scopedBlockInventorySchema(), &inventory) != nil || inventory.SchemaVersion != ScopedBlockInventorySchema || !inventory.Complete || inventory.Scope == nil ||
		decodeBlockSnapshot(inputs.Capabilities, blockCapabilitiesSchema(), &caps) != nil || caps.SchemaVersion != ScopedBlockCapabilitiesSchema || len(inventory.Ingress) != 1 || len(caps.Nodes) != 1 {
		return empty, CompileDiagnostic{Code: "unsupported-capability", Field: "compilationInputs", Details: "a dedicated scoped Linux block attachment is required"}
	}
	scope, err := inventory.Scope.Canonical()
	if err != nil {
		return empty, err
	}
	ingress, capability := inventory.Ingress[0], caps.Nodes[0]
	ref := claim.Interface
	if ingress.TenantID != claim.Subject.TenantID || ingress.SubjectID != claim.Subject.SubjectID || ingress.NodeID != ref.Scope.NodeID || ingress.NamespaceID != ref.Scope.NamespaceID || !validLinuxInterface(ingress.Interface) || len(ingress.Sources) == 0 || len(ingress.Sources) > 2 {
		return empty, CompileDiagnostic{Code: "ambiguous-identity", Field: "inventory.ingress", Details: "the aggregate must name exactly its registered native ingress"}
	}
	seen := map[int]bool{}
	for _, source := range ingress.Sources {
		if !source.IsValid() || source != source.Masked() || !validAddress(source.Addr()) || source.Bits() != 0 || seen[source.Addr().BitLen()] {
			return empty, CompileDiagnostic{Code: "ambiguous-identity", Field: "inventory.ingress.sources", Details: "aggregate classification must cover the entire explicitly selected address family"}
		}
		seen[source.Addr().BitLen()] = true
	}
	if capability.NodeID != ref.Scope.NodeID || capability.NamespaceID != ref.Scope.NamespaceID || capability.OwnerTenant != inputs.TenantID || capability.LeaseID != inputs.ResourceID || capability.Platform != "linux" || !capability.InetForward || !validPlanID(capability.NFTVersion) || !validNFTName(capability.Table) || !validNFTName(capability.Chain) || !validPathDigest(capability.BaseDigest) {
		return empty, CompileDiagnostic{Code: "ownership-conflict", Field: "capabilities.nodes", Details: "the binding requires its own exact resource-derived chain lease"}
	}
	return LinuxAggregateBindingInputs{Assignment: *claim, NativeInterface: ingress.Interface, Sources: slices.Clone(ingress.Sources), AllowedScope: scope,
		Lease: domain.LinuxBlockProgram{NodeID: capability.NodeID, NetworkNamespaceID: capability.NamespaceID, NFTVersion: capability.NFTVersion, Table: capability.Table, Chain: capability.Chain, LeaseID: capability.LeaseID, ExpectedBaseDigest: capability.BaseDigest}}, nil
}

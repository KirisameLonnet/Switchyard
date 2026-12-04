package compiler

import (
	"net/netip"
	"slices"
	"testing"

	"switchyard/internal/domain"
)

func TestWithdrawnMeshRolesExcludeRetainedSources(t *testing.T) {
	scope := RouteScope{NodeID: "company", NamespaceID: "root"}
	source := func(subject, address string) domain.OPNsensePolicySource {
		role := domain.RoleBindingSubject{TenantID: "tenant", NodeID: scope.NodeID, IngressPointID: "lan", SubjectID: subject}
		return domain.OPNsensePolicySource{SubjectID: domain.RoleBindingResourceID(role), InterfaceKey: "lan",
			Device: "vtnet1", Source: netip.MustParsePrefix(address)}
	}
	removed := source("withdrawn", "192.0.2.10/32")
	retained := source("retained-mesh", "192.0.2.11/32")
	local := source("local", "192.0.2.12/32")
	legacy := domain.OPNsensePolicySource{SubjectID: "legacy-without-scope", InterfaceKey: "lan", Device: "vtnet1",
		Source: netip.MustParsePrefix("192.0.2.13/32")}
	program := func(sources ...domain.OPNsensePolicySource) domain.OPNsensePolicyProgram {
		return domain.OPNsensePolicyProgram{Model: domain.OPNsensePolicyModel{Sources: sources}}
	}
	prior := program(removed, retained, local, legacy)
	plans := []OPNsenseStagedPlan{{Native: OPNsenseNativePlan{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID,
		Policy: &domain.OPNsensePolicyPreparation{Program: program(retained, local), WithdrawFrom: &prior,
			MeshLocal: &domain.OPNsenseMeshLocalBaseline{Program: program(local)}}}}}
	if got := withdrawnMeshRoles(plans); len(got) != 1 || !slices.Equal(got[scope], []string{removed.SubjectID, legacy.SubjectID}) {
		t.Fatalf("withdrawal attributed to wrong roles: %v", got)
	}
	plans[0].Native.Policy = &domain.OPNsensePolicyPreparation{
		Removal: &domain.OPNsensePolicyRemoval{Predecessor: program(removed, legacy)},
	}
	if got := withdrawnMeshRoles(plans); len(got) != 1 || !slices.Equal(got[scope], []string{removed.SubjectID, legacy.SubjectID}) {
		t.Fatalf("retirement attributed to wrong roles: %v", got)
	}
}

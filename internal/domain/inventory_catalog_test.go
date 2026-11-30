package domain

import "testing"

func TestInventoryCatalogScopesRequireSeparateOperations(t *testing.T) {
	queries := []InventoryCatalogQuery{{TenantID: "tenant", Kind: InventoryCatalogNodes}, {TenantID: "tenant", Kind: InventoryCatalogInterfaces, NodeID: "node", NamespaceID: "root"}, {TenantID: "tenant", Kind: InventoryCatalogSubjects, NodeID: "node", IngressPointID: "point"}, {TenantID: "tenant", Kind: InventoryCatalogEgresses, ResourceID: "resource"}}
	resources := []string{"tenant", "node", "node", "resource"}
	operations := []string{AuthOperationInventoryNodeList, AuthOperationInventoryInterfaceList, AuthOperationInventorySubjectList, AuthOperationInventoryEgressList}
	for i, q := range queries {
		if !q.Valid() || q.AuthorizationResource() != resources[i] || q.Operation() != operations[i] {
			t.Fatalf("invalid scope: %+v", q)
		}
		invalid := q
		invalid.TenantID = ""
		if invalid.Valid() {
			t.Fatal("accepted missing tenant")
		}
		invalid = q
		if q.Kind == InventoryCatalogEgresses {
			invalid.NodeID = "node"
		} else {
			invalid.ResourceID = "resource"
		}
		if invalid.Valid() {
			t.Fatalf("accepted irrelevant filter: %+v", invalid)
		}
	}
	if (InventoryCatalogQuery{TenantID: "tenant", Kind: "unknown"}).Valid() {
		t.Fatal("accepted unknown kind")
	}
}

package compiler

import (
	"slices"
	"testing"
)

func TestEgressCatalogValidatesMixedOwnershipAndRetainsScopes(t *testing.T) {
	snapshots := mixedRouteFixtures(t, false, false)
	rows, err := InventoryEgressCatalog("tenant", MixedRouteReleaseCompiler, snapshots)
	if err != nil || len(rows) < 2 {
		t.Fatalf("mixed catalogue: %+v %v", rows, err)
	}
	linux, pf := false, false
	for _, row := range rows {
		if row.EgressID == "" || row.NativeInterface == "" || row.NodeID == "" || row.NamespaceID == "" || row.LeaseID == "" || (row.Availability != "unknown" && row.Availability != "available" && row.Availability != "unavailable") {
			t.Fatalf("lost provenance: %+v", row)
		}
		if row.Platform == "linux" {
			linux = true
		}
		if row.Platform == "opnsense" {
			pf = true
			if row.SubjectID == "" || row.NativeConfigurationID == "" || row.Gateway == "" {
				t.Fatalf("lost PF binding: %+v", row)
			}
		}
	}
	if !linux || !pf {
		t.Fatal("missing a backend")
	}
	slices.Reverse(snapshots)
	again, err := InventoryEgressCatalog("tenant", MixedRouteReleaseCompiler, snapshots)
	if err != nil || !slices.Equal(rows, again) {
		t.Fatalf("unstable order: %+v %v", again, err)
	}
	if result, err := InventoryEgressCatalog("tenant", MixedRouteReleaseCompiler, mixedRouteFixtures(t, false, true)); err == nil || result != nil {
		t.Fatal("accepted conflicting node ownership")
	}
	if _, err := InventoryEgressCatalog("foreign", MixedRouteReleaseCompiler, snapshots); err == nil {
		t.Fatal("accepted other tenant")
	}
	if _, err := InventoryEgressCatalog("tenant", "unknown-backend", snapshots); err == nil {
		t.Fatal("accepted unknown compiler")
	}
}

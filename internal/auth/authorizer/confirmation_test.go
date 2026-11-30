package authorizer

import (
	"errors"
	"testing"

	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func TestConfirmationAuthorizationTracksModelAndCurrentFence(t *testing.T) {
	f := testFacts(t)
	a, _ := New(f)
	ref := domain.InventoryInterfaceReference{Scope: domain.InventoryObservationScope{NodeRecoveryScope: domain.NodeRecoveryScope{TenantID: testTenant, NodeID: testResource, NamespaceID: "root"}, IngressPointID: "point"}, Source: domain.InventorySource{Kind: domain.InventoryLinuxNetlink, NativeKey: "native"}, InterfaceID: "interface"}
	if _, err := a.AuthorizeInterfaceConfirmation(t.Context(), testActor, ref); !errors.Is(err, controller.ErrForbidden) {
		t.Fatalf("commit/read rights imply confirmation: %v", err)
	}
	f.cs.Schema = commitpolicy.MutationSnapshotSchema
	f.cs.Grants = append(f.cs.Grants, commitpolicy.Grant{Actor: testActor, Resource: testResource, Operation: domain.AuthOperationInventoryConfirm})
	refresh := func(revision uint64) {
		t.Helper()
		snapshot, err := DescribeSnapshot(revision, f.cs, f.rs)
		if err != nil {
			t.Fatal(err)
		}
		f.fence.Revision++
		f.fence.Fence.Generation++
		f.fence.Fence.Snapshot = snapshot
	}
	refresh(2)
	grant, err := a.AuthorizeInterfaceConfirmation(t.Context(), testActor, ref)
	if err != nil || grant.Decision.Operation != domain.AuthOperationInventoryConfirm {
		t.Fatalf("v2 exact confirmation: %+v %v", grant, err)
	}
	if _, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, domain.AuthUseRequest{TenantID: testTenant, ActorID: testActor, ResourceID: testResource, Operation: controller.CommitIntentOperation}, grant.Decision); err == nil {
		t.Fatal("confirmation decision reused as intent commit")
	}
	f.cs.Grants = f.cs.Grants[:1]
	refresh(3)
	if _, err := a.AuthorizeInterfaceConfirmation(t.Context(), testActor, ref); !errors.Is(err, controller.ErrForbidden) {
		t.Fatalf("cached confirmation survived revocation: %v", err)
	}
	if _, err := a.AuthorizeCommit(t.Context(), testActor, testTenant, testResource); err != nil {
		t.Fatalf("v2 lost explicitly retained intent grant: %v", err)
	}
}

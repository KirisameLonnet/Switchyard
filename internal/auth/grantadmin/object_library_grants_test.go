package grantadmin

import (
	"errors"
	"testing"

	"switchyard/internal/auth/authorizer"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func TestObjectLibraryCreatorGrantsAreExactAndReplayable(t *testing.T) {
	manager, fixture := newMemberFixture(t)
	auth, err := authorizer.New(fixture)
	if err != nil {
		t.Fatal(err)
	}
	grants, err := NewPolicyPackageGrants(fixture, fixture, auth, manager.publisher)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	request := domain.ObjectLibraryCreate{TenantID: memberTestTenant, Name: "Residential network", OperationID: "new-library"}
	manage, err := auth.AuthorizeTenantManage(ctx, memberTestAdmin, request.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	if err := grants.PublishObjectLibrary(ctx, memberTestAdmin, request, manage); err != nil {
		t.Fatal(err)
	}
	resource := domain.ObjectLibraryResourceID(request.TenantID, request.LibraryID(memberTestAdmin))
	if _, err := auth.AuthorizeIntentRead(ctx, memberTestAdmin, request.TenantID, resource); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.AuthorizeIntentRead(ctx, memberTestNew, request.TenantID, resource); !errors.Is(err, controller.ErrForbidden) {
		t.Fatalf("another account obtained access to the new resource: %v", err)
	}
	if exists, err := grants.ResumeObjectLibrary(ctx, memberTestAdmin, request); err != nil || !exists || fixture.applies != 1 {
		t.Fatalf("completed creation replay: %t, %v", exists, err)
	}
	request.Name = "Changed request"
	if _, err := grants.ResumeObjectLibrary(ctx, memberTestAdmin, request); !errors.Is(err, domain.ErrObjectLibraryOperation) {
		t.Fatalf("changed creation reused a saved operation: %v", err)
	}
}

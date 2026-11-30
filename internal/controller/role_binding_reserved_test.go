package controller

import (
	"errors"
	"testing"

	"switchyard/internal/domain"
)

func TestPolicySubmitCannotEstablishReservedRoleBindingResource(t *testing.T) {
	store := newMemoryAuthority()
	request := request("reserved-binding")
	request.ResourceID = domain.RoleBindingResourceID(domain.RoleBindingSubject{TenantID: request.TenantID, NodeID: "node", IngressPointID: "point", SubjectID: "role"})
	if _, err := service(t, store, allow()).Submit(t.Context(), request); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("policy established binding resource: %v", err)
	}
	if store.writes != 0 || store.work != 0 || store.audit != 0 {
		t.Fatal("rejected policy left publication writes")
	}
}

func TestPolicySubmitCannotEstablishObjectLibraryResource(t *testing.T) {
	store := newMemoryAuthority()
	request := request("reserved-library")
	request.ResourceID = domain.ObjectLibraryResourceID(request.TenantID, "shared objects")
	svc := service(t, store, allow())
	if _, err := svc.Submit(t.Context(), request); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("policy established object library resource: %v", err)
	}
	if _, err := svc.PreviewPlan(t.Context(), PreviewIntentRequest{ResourceID: request.ResourceID}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("native policy preview accepted object resource: %v", err)
	}
	if store.writes != 0 || store.work != 0 || store.audit != 0 {
		t.Fatal("rejected policy left publication writes")
	}
}

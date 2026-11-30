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

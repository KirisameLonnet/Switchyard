package authorizer

import (
	"context"
	"errors"
	"testing"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func TestConsoleDirectoryUsesCurrentActorAndFence(t *testing.T) {
	facts := testFacts(t)
	a, _ := New(facts)
	ctx := context.Background()
	first, err := a.ConsoleAccess(ctx, testActor, testTenant)
	if err != nil || first.TenantID != testTenant || first.AuthorizationRevision != 1 || len(first.Resources) != 2 {
		t.Fatalf("directory: %+v, %v", first, err)
	}
	if _, err := a.ConsoleAccess(ctx, "ungranted", testTenant); !errors.Is(err, controller.ErrForbidden) {
		t.Fatalf("foreign actor: %v", err)
	}
	// Caller mutation must not change cached grants used by other requests.
	first.Resources[0].Operations[0] = "forged"
	second, err := a.ConsoleAccess(ctx, testActor, testTenant)
	if err != nil || second.Resources[0].Operations[0] == "forged" {
		t.Fatal("directory shares writable cached data")
	}
	facts.cs.Grants = nil
	facts.rs.Grants = nil
	descriptor, err := DescribeSnapshot(2, facts.cs, facts.rs)
	if err != nil {
		t.Fatal(err)
	}
	facts.fence.Revision++
	facts.fence.Fence.Generation++
	facts.fence.Fence.Snapshot = descriptor
	if out, err := a.ConsoleAccess(ctx, testActor, testTenant); !errors.Is(err, controller.ErrForbidden) || out.TenantID != "" {
		t.Fatalf("revoked directory leaked: %+v, %v", out, err)
	}
	facts.fence.Fence.Phase = domain.AuthFenceTransition
	if out, err := a.ConsoleAccess(ctx, testActor, testTenant); err == nil || out.TenantID != "" {
		t.Fatalf("unknown fence leaked: %+v, %v", out, err)
	}
}

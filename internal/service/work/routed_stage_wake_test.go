package work

import (
	"context"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

type permitWaiterStub struct {
	RoutedReceiptWriter
	wait func(context.Context, domain.NodeRecoveryScope, [2]string) error
}

func (s permitWaiterStub) WaitRouteStagePermit(ctx context.Context, scope domain.NodeRecoveryScope, seen [2]string) error {
	return s.wait(ctx, scope, seen)
}

func TestRouteStageWaitRequiresAuthenticatedScope(t *testing.T) {
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "pf", NamespaceID: "root"}
	writer := permitWaiterStub{wait: func(_ context.Context, got domain.NodeRecoveryScope, seen [2]string) error {
		if got != scope || seen != [2]string{"past-protect", "past-activate"} {
			t.Fatalf("wait passed wrong scope or cursor: %+v, %v", got, seen)
		}
		return nil
	}}
	service := &RoutedReceiptService{enrolledStage: func(context.Context) (domain.NodeRecoveryScope, RoutedReceiptWriter, error) {
		return scope, writer, nil
	}}
	for _, other := range []domain.NodeRecoveryScope{{TenantID: "other", NodeID: "pf", NamespaceID: "root"},
		{TenantID: "tenant", NodeID: "other", NamespaceID: "root"}, {TenantID: "tenant", NodeID: "pf", NamespaceID: "other"}} {
		_, err := service.WaitRouteStagePermit(t.Context(), &v1.WaitRouteStagePermitRequest{
			TenantId: other.TenantID, NodeId: other.NodeID, NamespaceId: other.NamespaceID,
		})
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("unauthorized scope was not rejected: %v", err)
		}
	}
	reply, err := service.WaitRouteStagePermit(t.Context(), &v1.WaitRouteStagePermitRequest{
		TenantId: scope.TenantID, NodeId: scope.NodeID, NamespaceId: scope.NamespaceID,
		SeenProtectOperationId: "past-protect", SeenActivateOperationId: "past-activate",
	})
	if err != nil || !reply.GetChanged() {
		t.Fatalf("authorized wait did not produce a notification: %v, %v", reply, err)
	}
}

func TestRouteStageWaitTimeoutIsNormalCompletion(t *testing.T) {
	t.Parallel()
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "pf", NamespaceID: "root"}
	writer := permitWaiterStub{wait: func(ctx context.Context, _ domain.NodeRecoveryScope, _ [2]string) error {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > routeStageWaitLimit {
			t.Fatal("watch does not have a bounded lifetime")
		}
		<-ctx.Done()
		return ctx.Err()
	}}
	service := &RoutedReceiptService{enrolledStage: func(context.Context) (domain.NodeRecoveryScope, RoutedReceiptWriter, error) {
		return scope, writer, nil
	}}
	response, err := service.WaitRouteStagePermit(t.Context(), &v1.WaitRouteStagePermitRequest{
		TenantId: scope.TenantID, NodeId: scope.NodeID, NamespaceId: scope.NamespaceID,
	})
	if err != nil || response == nil || response.GetChanged() {
		t.Fatalf("an idle wait should expire without a wake: %v %v", response, err)
	}
}

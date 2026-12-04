//go:build linux || freebsd

package main

import (
	"context"
	"log/slog"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

const routeStagePollInterval = 5 * time.Second

// waitNodeRouteStage uses the same executor after a wake or a poll. A short
// grace period lets a healthy server return its normal bounded timeout.
func waitNodeRouteStage(ctx context.Context, receiver v1.RoutedReceiptServiceClient, scope domain.NodeRecoveryScope,
	last map[domain.NativeStage]nodeStageEvent, previousFallback *codes.Code, pollInterval time.Duration,
) {
	deadline := time.Now().Add(pollInterval)
	call, cancel := context.WithDeadline(ctx, deadline.Add(500*time.Millisecond))
	response, err := receiver.WaitRouteStagePermit(call, &v1.WaitRouteStagePermitRequest{
		TenantId: scope.TenantID, NodeId: scope.NodeID, NamespaceId: scope.NamespaceID,
		SeenProtectOperationId: last[domain.ProtectIngress].OperationID, SeenActivateOperationId: last[domain.ActivateIngress].OperationID,
	})
	cancel()
	if ctx.Err() != nil {
		return
	}
	code := status.Code(err)
	recordNodeStageFallback(ctx, previousFallback, code)
	if !response.GetChanged() {
		waitRoutedRetry(ctx, time.Until(deadline))
	}
}

// A failed discovery may leave an issued operation unknown. Use the bounded
// poll in this case so repeated wake hints cannot spin the same failed read.
func routeStageDiscoveryFailed(last map[domain.NativeStage]nodeStageEvent) bool {
	for _, stage := range [...]domain.NativeStage{domain.ProtectIngress, domain.ActivateIngress} {
		if event := last[stage]; event.State == "unavailable" && event.OperationID == "" {
			return true
		}
	}
	return false
}

func recordNodeStageFallback(ctx context.Context, previous *codes.Code, code codes.Code) {
	if ctx.Err() == nil && code != codes.OK && code != codes.NotFound && *previous != code {
		slog.WarnContext(ctx, "PF permit wake falling back to polling", "grpc_code", code.String())
	}
	*previous = code
}

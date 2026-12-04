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

const (
	routeStagePollInterval      = 5 * time.Second
	minRouteStageDiscoveryRetry = time.Second
)

// waitNodeRouteStage uses the same executor after a wake or a poll. A short
// grace period lets a healthy server return its normal bounded timeout.
func waitNodeRouteStage(ctx context.Context, receiver v1.RoutedReceiptServiceClient, scope domain.NodeRecoveryScope,
	last map[domain.NativeStage]nodeStageEvent, previousFallback *codes.Code, pollInterval time.Duration,
) {
	waitStarted := time.Now()
	deadline := waitStarted.Add(pollInterval)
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
	} else if routeStageDiscoveryFailed(last) {
		// An unseen permit can make successive waits return immediately.
		// Time spent in the wait counts toward the minimum retry interval.
		waitRoutedRetry(ctx, time.Until(waitStarted.Add(minRouteStageDiscoveryRetry)))
	}
}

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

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
	maxRouteStageDeniedRetry    = time.Minute
)

// waitNodeRouteStage uses the same executor after a wake or a poll. A short
// grace period lets a healthy server return its normal bounded timeout.
//
// While every stage is refused, full passes back off up to a minute. The cheap
// wake call still runs at the poll interval, so restored authorization starts
// the next pass without waiting out the backoff.
func waitNodeRouteStage(ctx context.Context, receiver v1.RoutedReceiptServiceClient, scope domain.NodeRecoveryScope,
	last map[domain.NativeStage]nodeStageEvent, previousFallback *codes.Code, deniedDelay *time.Duration, pollInterval time.Duration,
) {
	waitStarted := time.Now()
	deadline := waitStarted.Add(pollInterval)
	changed, code := callRouteStageWake(ctx, receiver, scope, last, previousFallback, deadline)
	if ctx.Err() != nil {
		return
	}
	if !routeStageDenied(last) {
		*deniedDelay = 0
	} else if code == codes.PermissionDenied {
		*deniedDelay = min(max(pollInterval, 2**deniedDelay), maxRouteStageDeniedRetry)
		resume := waitStarted.Add(*deniedDelay)
		for {
			next := deadline
			if resume.Before(next) {
				next = resume
			}
			waitRoutedRetry(ctx, time.Until(next))
			if ctx.Err() != nil || !time.Now().Before(resume) {
				return
			}
			deadline = time.Now().Add(pollInterval)
			if _, code = callRouteStageWake(ctx, receiver, scope, last, previousFallback, deadline); code != codes.PermissionDenied {
				return
			}
		}
	}
	if !changed {
		waitRoutedRetry(ctx, time.Until(deadline))
	} else if routeStageDiscoveryFailed(last) {
		// An unseen permit can make successive waits return immediately.
		// Time spent in the wait counts toward the minimum retry interval.
		waitRoutedRetry(ctx, time.Until(waitStarted.Add(minRouteStageDiscoveryRetry)))
	}
}

func callRouteStageWake(ctx context.Context, receiver v1.RoutedReceiptServiceClient, scope domain.NodeRecoveryScope,
	last map[domain.NativeStage]nodeStageEvent, previousFallback *codes.Code, deadline time.Time,
) (bool, codes.Code) {
	call, cancel := context.WithDeadline(ctx, deadline.Add(500*time.Millisecond))
	defer cancel()
	response, err := receiver.WaitRouteStagePermit(call, &v1.WaitRouteStagePermitRequest{
		TenantId: scope.TenantID, NodeId: scope.NodeID, NamespaceId: scope.NamespaceID,
		SeenProtectOperationId: last[domain.ProtectIngress].OperationID, SeenActivateOperationId: last[domain.ActivateIngress].OperationID,
	})
	code := status.Code(err)
	if ctx.Err() == nil {
		recordNodeStageFallback(ctx, previousFallback, code)
	}
	return response.GetChanged(), code
}

func routeStageDenied(last map[domain.NativeStage]nodeStageEvent) bool {
	for _, event := range last {
		if event.State != "unavailable" || !event.denied {
			return false
		}
	}
	return len(last) != 0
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

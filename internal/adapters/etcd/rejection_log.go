package etcd

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"switchyard/internal/domain"
)

func sanitizeEtcdLogValue(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || !utf8.ValidString(value) || strings.ContainsFunc(value, unicode.IsControl) {
		return ""
	}
	if len(value) > 128 {
		return value[:128]
	}
	return value
}

func formatEtcdNodeScope(scope domain.NodeRecoveryScope, extra ...string) string {
	var parts []string
	if tenant := sanitizeEtcdLogValue(scope.TenantID); tenant != "" {
		parts = append(parts, "tenant="+tenant)
	}
	if node := sanitizeEtcdLogValue(scope.NodeID); node != "" {
		parts = append(parts, "node="+node)
	}
	if ns := sanitizeEtcdLogValue(scope.NamespaceID); ns != "" {
		parts = append(parts, "namespace="+ns)
	}
	for i := 0; i+1 < len(extra); i += 2 {
		if val := sanitizeEtcdLogValue(extra[i+1]); val != "" {
			parts = append(parts, extra[i]+"="+val)
		}
	}
	if len(parts) == 0 {
		return "unknown"
	}
	return strings.Join(parts, "/")
}

func pfContinuationCode(err error) string {
	var reason domain.PFContinuationReason
	if errors.As(err, &reason) && string(reason) != "" {
		return string(reason)
	}
	return "pf-continuation-rejected"
}

func logPFContinuationRejection(ctx context.Context, detail, scope, operationID string, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	slog.WarnContext(ctx, "pf continuation rejected",
		"code", pfContinuationCode(err),
		"reason", detail,
		"scope", scope,
		"operationId", sanitizeEtcdLogValue(operationID),
	)
}

func routeStagePermitCode(err error) string {
	var continuation domain.PFContinuationReason
	if errors.As(err, &continuation) && string(continuation) != "" {
		return string(continuation)
	}
	switch {
	case err == nil:
		return "route-stage-snapshot-changed"
	case errors.Is(err, domain.ErrRouteStagePermit):
		return "route-stage-permit-rejected"
	case errors.Is(err, domain.ErrRouteStageReceipt):
		return "route-stage-receipt-rejected"
	case errors.Is(err, domain.ErrRouteStageObservation):
		return "route-stage-observation-rejected"
	case errors.Is(err, domain.ErrRouteStageConflict):
		return "route-stage-conflict"
	case errors.Is(err, ErrRoutedDependency):
		return "route-stage-dependency-not-ready"
	default:
		return "route-stage-permit-unavailable"
	}
}

func logRouteStagePermitRejection(ctx context.Context, event, branch string, scope domain.NodeRecoveryScope,
	stage domain.NativeStage, operationID, workID string, err error, duration time.Duration,
) {
	if ctx == nil {
		ctx = context.Background()
	}
	attrs := []any{
		"code", routeStagePermitCode(err),
		"reason", branch,
		"branch", branch,
		"scope", formatEtcdNodeScope(scope, "stage", string(stage)),
		"operationId", sanitizeEtcdLogValue(operationID),
		"duration_ms", duration.Milliseconds(),
	}
	if w := sanitizeEtcdLogValue(workID); w != "" {
		attrs = append(attrs, "workId", w)
	}
	slog.WarnContext(ctx, event, attrs...)
}

// Package pfstage records local, monotonic timings for routed PF operations.
package pfstage

import (
	"context"
	"log/slog"
	"time"

	"switchyard/internal/domain"
)

type traceKey struct{}

type stepTiming struct {
	step       string
	start, end time.Time
}

type trace struct {
	steps      []stepTiming
	observedAt string
}

const (
	Claim            = "claim"
	Recheck          = "recheck"
	ModelWrite       = "policy-model-write"
	ConfigSync       = "config-sync"
	FilterReload     = "filter-reload"
	Readback         = "rule-readback"
	KillStates       = "kill-source-states"
	PrepareReceipt   = "prepare-receipt"
	ReceiptAdmission = "receipt-admission"
	ReceiptCAS       = "receipt-cas"
)

// Begin keeps logging off the execution path by emitting the timings when
// the attempt has returned. A trace belongs to one sequential stage attempt.
func Begin(ctx context.Context, permit domain.RouteStagePermit, component string) (context.Context, func(error)) {
	if ctx == nil || permit.Target.Platform != "opnsense" ||
		(permit.Target.Stage != domain.ProtectIngress && permit.Target.Stage != domain.ActivateIngress) ||
		!slog.Default().Enabled(ctx, slog.LevelInfo) {
		return ctx, func(error) {}
	}
	start := time.Now()
	t := &trace{}
	return context.WithValue(ctx, traceKey{}, t), func(err error) {
		t.steps = append(t.steps, stepTiming{"attempt", start, time.Now()})
		result := "ok"
		if err != nil {
			result = "error"
		}
		for _, step := range t.steps {
			slog.InfoContext(ctx, "routed PF stage timing",
				"operation_id", permit.OperationID, "stage", permit.Target.Stage,
				"component", component, "step", step.step, "result", result,
				"attempt_started_at", start.UTC(), "started_at", step.start.UTC(), "finished_at", step.end.UTC(),
				"duration_us", step.end.Sub(step.start).Microseconds(),
				"issued_at", permit.IssuedAt, "observed_at", t.observedAt, "recovery", permit.RecoveryFrom != "")
		}
	}
}

// Observe records the timestamp from the signed receipt, when available.
func Observe(ctx context.Context, at string) {
	if ctx == nil {
		return
	}
	if t, _ := ctx.Value(traceKey{}).(*trace); t != nil {
		t.observedAt = at
	}
}

func Step(ctx context.Context, name string) func() {
	if ctx == nil {
		return func() {}
	}
	t, _ := ctx.Value(traceKey{}).(*trace)
	if t == nil {
		return func() {}
	}
	start := time.Now()
	return func() {
		t.steps = append(t.steps, stepTiming{name, start, time.Now()})
	}
}

// WithoutTrace keeps recovery and rollback writes out of forward-stage
// timings while preserving cancellation and other context values.
func WithoutTrace(ctx context.Context) context.Context {
	if t, _ := ctx.Value(traceKey{}).(*trace); t != nil {
		return context.WithValue(ctx, traceKey{}, (*trace)(nil))
	}
	return ctx
}

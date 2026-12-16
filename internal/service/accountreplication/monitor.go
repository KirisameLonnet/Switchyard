// Package accountreplication judges the health of the PostgreSQL logical
// replication subscription that carries account identities between the two
// sites. It only observes and reports; it never skips a conflicting
// transaction, because skipping silently drops one site's account change.
package accountreplication

import (
	"context"
	"log/slog"
	"time"

	"switchyard/internal/observability"
)

// Event names recorded on switchyard_events_total with component
// "account-replication". The conflict event is the account replication
// conflict alert; the interrupted event is the account replication stopped alert.
const (
	Component        = "account-replication"
	EventConflict    = "conflict"
	EventInterrupted = "interrupted"
)

// Sample is one reading of the local subscription. Counters are cumulative
// since the last statistics reset.
type Sample struct {
	// Exists is false when the subscription is not defined in this database.
	Exists  bool
	Enabled bool
	// ApplyRunning is true when a leader apply worker has a process.
	ApplyRunning bool
	// ErrorCount is apply_error_count plus sync_error_count.
	ErrorCount int64
}

// Source reads one sample. An error means the database could not be read; that
// is a database availability problem, not a replication verdict.
type Source interface {
	Sample(context.Context) (Sample, error)
}

// Verdict is the judged replication state.
type Verdict int

const (
	Healthy Verdict = iota
	// Interrupted means the subscription is missing, disabled or has no running
	// apply worker, without evidence of an apply error.
	Interrupted
	// Conflict means the apply worker is failing on incoming changes, typically
	// because both sites changed the same row.
	Conflict
)

func (v Verdict) String() string {
	switch v {
	case Conflict:
		return "conflict"
	case Interrupted:
		return "interrupted"
	}
	return "healthy"
}

// Judge keeps the previous error counter and a count of consecutive samples
// with no apply worker. A missing worker alone is tolerated for StallSamples-1
// samples because PostgreSQL restarts workers after every error and reload.
type Judge struct {
	// StallSamples is how many consecutive samples without a running apply
	// worker count as an interruption. Zero means 2.
	StallSamples int

	seen    bool
	last    int64
	stalled int
}

// Observe folds one sample in and returns the verdict.
//
// A counter that grew since the previous sample is a conflict, whether or not
// the worker is currently alive. On the first sample growth is unknown, so an old,
// already handled error does not raise a fresh alert after the checker restarts A subscription disabled while the
// counter is nonzero (disable_on_error) is a conflict, not a plain stop.
func (j *Judge) Observe(s Sample) Verdict {
	limit := j.StallSamples
	if limit <= 0 {
		limit = 2
	}
	grew := j.seen && s.ErrorCount > j.last
	// A reset of the statistics lowers the counter and becomes the new baseline.
	j.seen = true
	j.last = s.ErrorCount
	if !s.Exists {
		j.stalled = 0
		return Interrupted
	}
	if s.ApplyRunning {
		j.stalled = 0
	} else {
		j.stalled++
	}
	if grew {
		return Conflict
	}
	if !s.Enabled {
		if s.ErrorCount > 0 {
			return Conflict
		}
		return Interrupted
	}
	if !s.ApplyRunning && j.stalled >= limit {
		return Interrupted
	}
	return Healthy
}

// Monitor polls a Source and records events while a problem persists, so an
// alert rule over the counter stays firing until the operator resolves it.
type Monitor struct {
	name     string
	source   Source
	interval time.Duration
	judge    Judge
	report   func(string, Verdict)
}

// NewMonitor returns nil when the source is missing or the interval is outside
// 1s to 10m.
func NewMonitor(name string, source Source, interval time.Duration) *Monitor {
	if source == nil || interval < time.Second || interval > 10*time.Minute {
		return nil
	}
	return &Monitor{name: name, source: source, interval: interval, report: record}
}

func record(name string, v Verdict) {
	switch v {
	case Conflict:
		observability.Event(Component, EventConflict)
		slog.Error("account replication conflict: the subscription is failing to apply changes; compare the rows before any skip", "subscription", name)
	case Interrupted:
		observability.Event(Component, EventInterrupted)
		slog.Error("account replication interrupted: the subscription is missing, disabled or has no apply worker", "subscription", name)
	}
}

// Check performs one poll and returns the verdict. A read error returns
// Healthy and the error; database availability is reported elsewhere.
func (m *Monitor) Check(ctx context.Context) (Verdict, error) {
	sample, err := m.source.Sample(ctx)
	if err != nil {
		return Healthy, err
	}
	verdict := m.judge.Observe(sample)
	m.report(m.name, verdict)
	return verdict, nil
}

// Run polls until ctx ends.
func (m *Monitor) Run(ctx context.Context) {
	if m == nil {
		return
	}
	ticker := time.NewTicker(m.interval)
	defer ticker.Stop()
	for {
		cctx, cancel := context.WithTimeout(ctx, m.interval)
		if _, err := m.Check(cctx); err != nil && ctx.Err() == nil {
			slog.Warn("account replication status could not be read")
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

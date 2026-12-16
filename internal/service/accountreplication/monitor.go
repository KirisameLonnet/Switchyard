// Package accountreplication judges the health of the PostgreSQL logical
// replication subscription that carries account identities between the two
// sites. It only observes and reports; it never skips a conflicting
// transaction, because skipping silently drops one site's account change.
package accountreplication

import (
	"context"
	"errors"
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
	// EventInformational counts growth of conflict counters that do not raise an
	// alert (origin differs, missing rows).
	EventInformational = "informational"
)

// Sample is one reading of the local subscription. Counters are cumulative
// since the last statistics reset.
type Sample struct {
	// Exists is false when the subscription is not defined in this database.
	Exists  bool
	Enabled bool
	// ApplyRunning is true when a leader apply worker has a process.
	ApplyRunning bool
	// Conflicts is the sum of the confl_* counters that block apply:
	// confl_insert_exists, confl_update_exists and confl_multiple_unique_conflicts.
	// apply_error_count is deliberately not part of it: it also counts connection
	// errors such as a peer that is down.
	Conflicts int64
	// Informational is the sum of the counters that do not block apply and
	// misfire on ordinary sequential edits across sites (update_origin_differs,
	// update_missing, delete_origin_differs, delete_missing). It never raises a
	// verdict; growth is exported as an event only.
	Informational int64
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
	// Interrupted means the subscription is missing, disabled or has had no
	// apply worker for several consecutive samples.
	Interrupted
	// Conflict means a confl_* counter is above zero: both sites changed the same
	// data and PostgreSQL detected it. The state lasts until the operator has
	// compared and repaired the rows and reset the counters with
	// pg_stat_reset_subscription_stats.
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

// Judge keeps a count of consecutive samples with no apply worker. A missing
// worker alone is tolerated for StallSamples-1 samples because PostgreSQL
// restarts workers after errors and reloads.
type Judge struct {
	// StallSamples is how many consecutive samples without a running apply
	// worker count as an interruption. Zero means 2.
	StallSamples int

	stalled int
}

// Observe folds one sample in and returns the verdict.
//
// The rule is a baseline of zero: any confl_* count above zero is a conflict,
// every sample, until the operator resets the statistics after repairing the
// data. A growing apply_error_count with unchanged confl_* is not a conflict;
// it is a connection-type error and shows up as a missing apply worker.
func (j *Judge) Observe(s Sample) Verdict {
	limit := j.StallSamples
	if limit <= 0 {
		limit = 2
	}
	if !s.Exists {
		j.stalled = 0
		return Interrupted
	}
	if s.ApplyRunning {
		j.stalled = 0
	} else {
		j.stalled++
	}
	if s.Conflicts > 0 {
		return Conflict
	}
	if !s.Enabled {
		return Interrupted
	}
	if !s.ApplyRunning && j.stalled >= limit {
		return Interrupted
	}
	return Healthy
}

// ErrPeerUnreachable is returned by a Comparer when the peer site could not be
// read. The monitor reports Interrupted for it and does not compare.
var ErrPeerUnreachable = errors.New("account replication peer is unreachable")

// Divergence names one row that differs between the two sites. Key is the
// primary key text only; row contents and credential hashes never leave the
// comparer.
type Divergence struct {
	Table string
	Key   string
}

// Comparer compares the published rows of this site with the peer's. It
// returns the rows that differ now, or ErrPeerUnreachable.
type Comparer interface {
	Compare(context.Context) ([]Divergence, error)
}

// Detail is what a verdict was based on, for logs.
type Detail struct {
	// Diverged lists rows that differed for consecutive cycles (capped).
	Diverged []Divergence
	// PeerUnreachable is true when the comparison could not run.
	PeerUnreachable bool
}

const maxDetail = 10

// Monitor polls a Source, optionally compares rows with the peer, and records
// events while a problem persists, so an alert rule over the counter stays
// firing until the operator resolves it.
type Monitor struct {
	name     string
	source   Source
	comparer Comparer
	interval time.Duration
	judge    Judge
	report   func(string, Verdict, Detail)

	informational    int64
	informationalSet bool
	previous         map[Divergence]bool
}

// NewMonitor returns nil when the source is missing or the interval is outside
// 1s to 10m.
func NewMonitor(name string, source Source, interval time.Duration) *Monitor {
	if source == nil || interval < time.Second || interval > 10*time.Minute {
		return nil
	}
	return &Monitor{name: name, source: source, interval: interval, report: record}
}

// WithComparer enables row comparison against the peer site and returns m.
func (m *Monitor) WithComparer(c Comparer) *Monitor {
	if m != nil {
		m.comparer = c
	}
	return m
}

func record(name string, v Verdict, d Detail) {
	switch v {
	case Conflict:
		observability.Event(Component, EventConflict)
		if len(d.Diverged) > 0 {
			for _, row := range d.Diverged {
				slog.Error("account replication conflict: row differs between the sites", "subscription", name, "table", row.Table, "key", row.Key)
			}
			return
		}
		slog.Error("account replication conflict: the subscription recorded apply-blocking conflicts; compare the rows on both sites and repair before resetting the statistics", "subscription", name)
	case Interrupted:
		observability.Event(Component, EventInterrupted)
		if d.PeerUnreachable {
			slog.Error("account replication interrupted: the peer site cannot be read", "subscription", name)
			return
		}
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
	if m.informationalSet && sample.Informational > m.informational {
		observability.Event(Component, EventInformational)
	}
	m.informational, m.informationalSet = sample.Informational, true
	var detail Detail
	if m.comparer != nil {
		diverged, cerr := m.comparer.Compare(ctx)
		switch {
		case errors.Is(cerr, ErrPeerUnreachable):
			m.previous = nil
			detail.PeerUnreachable = true
			if verdict == Healthy {
				verdict = Interrupted
			}
		case cerr != nil:
			// A local failure to compare must not hide the counter verdict.
			m.previous = nil
			slog.Warn("account replication row comparison failed", "subscription", m.name)
		default:
			current := make(map[Divergence]bool, len(diverged))
			for _, row := range diverged {
				current[row] = true
				if m.previous[row] && len(detail.Diverged) < maxDetail {
					detail.Diverged = append(detail.Diverged, row)
				}
			}
			m.previous = current
			if len(detail.Diverged) > 0 {
				verdict = Conflict
			}
		}
	}
	m.report(m.name, verdict, detail)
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

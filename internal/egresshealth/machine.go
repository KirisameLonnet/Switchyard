// Package egresshealth decides whether one egress is usable from timestamped
// probe results. It is pure calculation: no platform, socket, clock or command
// access. Callers inject probe results, so the same evidence always produces
// the same state.
//
// Health is proven only by probe results. Carrier up is a prerequisite, never
// proof of reachability; carrier down rejects the egress immediately.
//
// Phase rules:
//   - healthy: the last recovery proof succeeded and no probe has failed since.
//   - suspect: a probe failed but no fault was declared, or the egress has not
//     yet proven itself. Degraded evidence, not a declared fault.
//   - down: the failure threshold was reached consecutively, or the device
//     carrier is down.
//   - recovering: probes succeed after a down phase, but the recovery count,
//     window or minimum dwell is not yet satisfied.
//
// Leaving healthy needs one failed probe; returning needs consecutive
// successes inside the recovery window and the minimum dwell since health was
// lost. Evidence that alternates therefore stays suspect instead of
// oscillating, and a flapping link cannot be declared healthy again early.
package egresshealth

import (
	"errors"
	"slices"
	"time"

	"switchyard/internal/domain"
)

var ErrEgressHealth = errors.New("invalid egress health registration or probe result")

// Transition is one state change. From and To differ; At is the observation
// time of the result that caused it.
type Transition struct {
	EgressID string
	From     domain.EgressHealthPhase
	To       domain.EgressHealthPhase
	At       time.Time
	Result   domain.EgressProbeResult
}

type egress struct {
	config       domain.EgressProbeConfig
	state        domain.EgressHealthState
	failures     uint32
	successes    []time.Time
	degradedAt   time.Time
	lastObserved time.Time
}

// Machine holds the health of registered egresses. It is not safe for
// concurrent use; a node owns one machine on one goroutine.
type Machine struct {
	egresses map[string]*egress
}

func New() *Machine {
	return &Machine{egresses: map[string]*egress{}}
}

// Register starts an egress as suspect: no probe has proven it usable yet. The
// first healthy declaration needs the configured recovery successes inside the
// recovery window, but no minimum dwell, because no healthy phase was lost. One
// rule therefore applies at boot and after a fault, so a flapping egress cannot
// become healthy earlier just because the node restarted.
func (m *Machine) Register(id string, config domain.EgressProbeConfig, now time.Time) error {
	if m == nil || !validID(id) || !config.Valid() || now.IsZero() {
		return ErrEgressHealth
	}
	if _, exists := m.egresses[id]; exists {
		return ErrEgressHealth
	}
	m.egresses[id] = &egress{config: config, state: domain.EgressHealthState{EgressID: id, Phase: domain.EgressHealthSuspect, ChangedAt: now.UTC()}}
	return nil
}

// Remove drops an egress, for example after its registration was deleted.
func (m *Machine) Remove(id string) bool {
	if m == nil {
		return false
	}
	if _, ok := m.egresses[id]; !ok {
		return false
	}
	delete(m.egresses, id)
	return true
}

func (m *Machine) Registered(id string) bool {
	if m == nil {
		return false
	}
	_, ok := m.egresses[id]
	return ok
}

func (m *Machine) State(id string) (domain.EgressHealthState, bool) {
	if m == nil {
		return domain.EgressHealthState{}, false
	}
	entry, ok := m.egresses[id]
	if !ok {
		return domain.EgressHealthState{}, false
	}
	return entry.state, true
}

// States returns a copy of every registered egress in stable ID order.
func (m *Machine) States() []domain.EgressHealthState {
	if m == nil {
		return nil
	}
	states := make([]domain.EgressHealthState, 0, len(m.egresses))
	for _, entry := range m.egresses {
		states = append(states, entry.state)
	}
	slices.SortFunc(states, func(a, b domain.EgressHealthState) int {
		return compareIDs(a.EgressID, b.EgressID)
	})
	return states
}

// Feed applies one probe result. It returns the current state plus a transition
// when the phase changed. Results must carry strictly increasing observation
// times; a replayed or out-of-order result is refused instead of counting twice
// or reordering history.
func (m *Machine) Feed(id string, result domain.EgressProbeResult) (domain.EgressHealthState, *Transition, error) {
	if m == nil {
		return domain.EgressHealthState{}, nil, ErrEgressHealth
	}
	entry, ok := m.egresses[id]
	if !ok || !result.Valid() || !entry.lastObserved.IsZero() && !result.ObservedAt.After(entry.lastObserved) {
		return domain.EgressHealthState{}, nil, ErrEgressHealth
	}
	now := result.ObservedAt.UTC()
	entry.lastObserved = now
	from := entry.state.Phase
	entry.state.LastResult = result

	switch {
	case !result.CarrierUp:
		// Carrier down is a declared fault: the interface cannot carry the
		// egress at all, so no probe budget or recovery count applies.
		entry.failures, entry.successes = 0, nil
		entry.markDegraded(now)
		entry.moveTo(domain.EgressHealthDown, now)
	case result.Reachable:
		entry.failures = 0
		entry.recordSuccess(now)
		if from != domain.EgressHealthHealthy && entry.recovered(now) {
			entry.successes, entry.degradedAt = nil, time.Time{}
			entry.moveTo(domain.EgressHealthHealthy, now)
		} else if from == domain.EgressHealthDown {
			entry.moveTo(domain.EgressHealthRecovering, now)
		}
	default:
		entry.successes = nil
		entry.markDegraded(now)
		entry.failures++
		switch {
		case from == domain.EgressHealthRecovering || entry.failures >= entry.config.FailureThreshold:
			// A recovering egress is down again on the first failure: the
			// recovery evidence is disproven, not merely degraded.
			entry.moveTo(domain.EgressHealthDown, now)
		case from == domain.EgressHealthHealthy:
			entry.moveTo(domain.EgressHealthSuspect, now)
		}
	}

	if entry.state.Phase == from {
		return entry.state, nil, nil
	}
	return entry.state, &Transition{EgressID: id, From: from, To: entry.state.Phase, At: now, Result: result}, nil
}

func (e *egress) moveTo(phase domain.EgressHealthPhase, now time.Time) {
	if e.state.Phase == phase {
		return
	}
	e.state.Phase = phase
	e.state.ChangedAt = now
}

func (e *egress) markDegraded(at time.Time) {
	if e.degradedAt.IsZero() {
		e.degradedAt = at
	}
}

// recordSuccess keeps only consecutive successes inside the recovery window.
func (e *egress) recordSuccess(at time.Time) {
	e.successes = append(e.successes, at)
	cutoff := at.Add(-e.config.RecoveryWindow)
	e.successes = slices.DeleteFunc(e.successes, func(stamp time.Time) bool { return stamp.Before(cutoff) })
	if limit := int(e.config.RecoverySuccesses); len(e.successes) > limit {
		e.successes = e.successes[len(e.successes)-limit:]
	}
}

// recovered requires the configured success count inside the recovery window
// and the minimum dwell since health was lost. The success slice only ever
// holds consecutive successes, because a failed or carrier-down result clears
// it, so partial success never counts.
func (e *egress) recovered(at time.Time) bool {
	if uint32(len(e.successes)) < e.config.RecoverySuccesses {
		return false
	}
	return e.degradedAt.IsZero() || at.Sub(e.degradedAt) >= e.config.MinDwell
}

func compareIDs(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func validID(id string) bool {
	return id != "" && len(id) <= 256 && !slices.ContainsFunc([]rune(id), func(ch rune) bool {
		return ch < 0x20 || ch == 0x7f
	})
}

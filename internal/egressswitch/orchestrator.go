// Package egressswitch decides what a node's local egress selector should do
// from one published plan and the probe health of its candidates. It is pure
// calculation: the caller injects the clock, health evidence and directives, so
// the same inputs always produce the same decisions.
//
// Rules (director ruling for icsm-1377):
//   - suspect never switches; the group keeps its current candidate. A suspect
//     candidate that stays suspect past the stall threshold raises one alert.
//   - down switches to the first healthy candidate in the approved order.
//   - a healthy higher-priority candidate is restored only after the cooldown
//     since the last move, and only in auto mode.
//   - the switch cap counts moves inside one window; an over-cap move keeps the
//     current candidate and raises an alert instead.
//   - when the current candidate is down and no candidate is healthy the group
//     is blocked (empty selector), which the dataplane renders as a managed drop
//     and never a default route.
//   - fixed mode and a manual pin never switch automatically; a fault alerts.
//
// Leaving and restoring the managed block is not a preference change, so the
// cap and cooldown do not keep a healthy group blocked.
package egressswitch

import (
	"errors"
	"time"

	"switchyard/internal/domain"
)

var ErrEgressSwitch = errors.New("invalid egress switch input")

// SuspectStallThreshold is how long a candidate may stay suspect before the
// node alerts that it is degraded without a declared fault.
const SuspectStallThreshold = 5 * time.Minute

// Candidate is one approved candidate's current health. Position must equal the
// slice index, because the selector position is the index in the published
// plan.
type Candidate struct {
	Position   domain.SelectorPosition
	EgressID   string
	Phase      domain.EgressHealthPhase
	ObservedAt time.Time
	Failure    domain.EgressProbeFailure
}

// Input is one decision round for one policy group.
type Input struct {
	TenantID    string
	NodeID      string
	NamespaceID string
	PlanHash    string
	GroupID     string
	Directive   domain.EgressSwitchDirective
	// Pin is the operator's current manual choice, or nil when none is in
	// force. It must name a position of this plan's group; a pin from another
	// plan is refused rather than silently ignored.
	Pin        *domain.EgressSwitchPin
	State      domain.EgressSwitchState
	Candidates []Candidate
	Now        time.Time
}

// Action is the dataplane change a decision asks for.
type Action string

const (
	ActionNone   Action = "none"
	ActionSwitch Action = "switch"
	ActionBlock  Action = "block"
)

// Decision is one round's result. NewState is always what to persist, even when
// nothing moved. Observation is set only when the selector must move; Alerts
// are set when the node could not honour the directive.
type Decision struct {
	Action      Action
	Position    domain.SelectorPosition
	NewState    domain.EgressSwitchState
	Observation *domain.EgressSwitchObservation
	Alerts      []domain.EgressSwitchAlert
}

func (in Input) valid() bool {
	if in.TenantID == "" || in.NodeID == "" || in.NamespaceID == "" || len(in.PlanHash) != 64 ||
		len(in.GroupID) != 16 || !in.Directive.Valid() || in.Now.IsZero() || len(in.Candidates) < 2 {
		return false
	}
	for index, candidate := range in.Candidates {
		if candidate.Position != domain.SelectorPosition(index) || candidate.EgressID == "" ||
			!candidate.Phase.Valid() || candidate.ObservedAt.IsZero() {
			return false
		}
	}
	return true
}

// Decide computes the next local decision. State.Since is when the current
// position was installed; State.SwitchedAt is when the last move happened and
// drives the cooldown; State.SwitchTimes feeds the cap. An empty State.GroupID
// starts a group at the published initial position 0.
func Decide(in Input) (Decision, error) {
	if !in.valid() {
		return Decision{}, ErrEgressSwitch
	}
	state := in.State
	if state.GroupID == "" {
		// The first persisted record starts at the published initial position
		// and sequence 1; only real moves advance it.
		state = domain.EgressSwitchState{GroupID: in.GroupID, PlanHash: in.PlanHash, Position: 0, Since: in.Now.UTC(), Sequence: 1}
	}
	// The directive's operator choice is the only pin in force. A nil pin
	// clears a persisted one, so revoking it needs no separate tombstone.
	if in.Pin != nil {
		if !in.Pin.ValidFor(in.GroupID, in.PlanHash, len(in.Candidates)) {
			return Decision{}, ErrEgressSwitch
		}
		pin := *in.Pin
		state.Pin = &pin
	} else {
		state.Pin = nil
	}
	if state.GroupID != in.GroupID || state.PlanHash != in.PlanHash || state.Since.IsZero() ||
		!state.Blocked && !state.Position.ValidFor(len(in.Candidates)) || state.Blocked && state.Position != 0 {
		return Decision{}, ErrEgressSwitch
	}
	now := in.Now.UTC()
	current := int(state.Position)
	decision := Decision{Action: ActionNone, Position: state.Position}

	// A manual pin is an explicit operator choice and is never overridden
	// automatically. A fault on the pinned candidate only alerts.
	if state.Pin != nil && !state.Blocked {
		pinned := int(state.Pin.Position)
		if in.Candidates[pinned].Phase == domain.EgressHealthDown {
			decision.Alerts = append(decision.Alerts, in.raise(&state, domain.EgressSwitchPinnedFault, pinned, "pinned candidate is down")...)
			return in.finish(decision, state)
		}
		// The pin only takes effect through the selector. It overrides the
		// cooldown because it is an explicit operator choice, but never the
		// switch cap: a pin that flaps still stops at the current candidate.
		if current != pinned && in.Candidates[pinned].Phase == domain.EgressHealthHealthy {
			return in.cappedMove(decision, state, pinned, "operator-pinned")
		}
		return in.finish(decision, state)
	}

	if state.Blocked {
		// Restoring service is not a preference change: the cap and cooldown
		// do not apply. A manual pin still wins over the first healthy
		// candidate, because it is the operator's explicit choice.
		if state.Pin != nil && in.Candidates[state.Pin.Position].Phase == domain.EgressHealthHealthy {
			return in.move(decision, state, int(state.Pin.Position), "candidate-healthy"), nil
		}
		if target, ok := firstHealthy(in.Candidates); ok {
			return in.move(decision, state, target, "candidate-healthy"), nil
		}
		return in.finish(decision, state)
	}

	switch in.Candidates[current].Phase {
	case domain.EgressHealthHealthy:
		state.SuspectSince = time.Time{}
		state.AlertKind = ""
		if in.Directive.Mode == domain.EgressSwitchFixed {
			return in.finish(decision, state)
		}
		if priority, ok := higherHealthy(in.Candidates, current); ok {
			if state.SwitchedAt.IsZero() || now.Sub(state.SwitchedAt) >= in.Directive.Cooldown {
				return in.cappedMove(decision, state, priority, "candidate-recovered")
			}
		}
	case domain.EgressHealthSuspect:
		// Degraded without a declared fault: keep using the current candidate.
		if state.SuspectSince.IsZero() {
			state.SuspectSince = now
		}
		if now.Sub(state.SuspectSince) >= SuspectStallThreshold {
			decision.Alerts = append(decision.Alerts, in.raise(&state, domain.EgressSwitchSuspectStalled, current,
				"current candidate stayed suspect without a declared fault")...)
		}
	case domain.EgressHealthRecovering:
		// The candidate is re-proving itself after a fault. The auto switch
		// already happened when it was down, so keep serving it and do not
		// switch again; the same stall alert applies while it stays unproven.
		if state.SuspectSince.IsZero() {
			state.SuspectSince = now
		}
		if now.Sub(state.SuspectSince) >= SuspectStallThreshold {
			decision.Alerts = append(decision.Alerts, in.raise(&state, domain.EgressSwitchSuspectStalled, current,
				"current candidate stayed in recovery without proving itself")...)
		}
	case domain.EgressHealthDown:
		state.SuspectSince = time.Time{}
		state.AlertKind = ""
		if in.Directive.Mode == domain.EgressSwitchFixed {
			decision.Alerts = append(decision.Alerts, in.raise(&state, domain.EgressSwitchFixedFault, current,
				"fixed mode does not switch on a fault")...)
			return in.finish(decision, state)
		}
		target, ok := nextHealthy(in.Candidates, current)
		if ok {
			return in.cappedMove(decision, state, target, "candidate-down")
		}
		// No candidate can carry the group: block it. The dataplane drops the
		// group's traffic instead of falling back to a default route.
		decision.Alerts = append(decision.Alerts, in.raise(&state, domain.EgressSwitchAllFaulted, current,
			"no candidate is healthy; the group is blocked")...)
		return in.block(decision, state), nil
	}
	return in.finish(decision, state)
}

func (in Input) move(decision Decision, state domain.EgressSwitchState, target int, reason string) Decision {
	previous := int(state.Position)
	wasBlocked := state.Blocked
	state.Sequence++
	state.AlertKind = ""
	state.Position, state.Blocked = domain.SelectorPosition(target), false
	state.Since, state.SwitchedAt = in.Now.UTC(), in.Now.UTC()
	state.SwitchTimes = appendSwitchTime(state.SwitchTimes, in.Now.UTC())
	observation := in.observation(state.Sequence, reason, previous, target, false, wasBlocked)
	decision.Action, decision.Position, decision.NewState, decision.Observation = ActionSwitch, state.Position, state, &observation
	return decision
}

// cappedMove applies the switch cap before switching. Over the cap the group
// keeps its current candidate and alerts.
func (in Input) cappedMove(decision Decision, state domain.EgressSwitchState, target int, reason string) (Decision, error) {
	now := in.Now.UTC()
	recent := make([]time.Time, 0, len(state.SwitchTimes))
	for _, at := range state.SwitchTimes {
		if now.Sub(at) < in.Directive.SwitchWindow {
			recent = append(recent, at)
		}
	}
	state.SwitchTimes = recent
	if uint32(len(recent)) >= in.Directive.MaxSwitches {
		decision.Alerts = append(decision.Alerts, in.raise(&state, domain.EgressSwitchRateLimited, int(state.Position),
			"switch cap reached; keeping the current candidate")...)
		return in.finish(decision, state)
	}
	return in.move(decision, state, target, reason), nil
}

func (in Input) block(decision Decision, state domain.EgressSwitchState) Decision {
	previous := int(state.Position)
	state.Sequence++
	state.Position, state.Blocked = 0, true
	state.Since, state.SwitchedAt = in.Now.UTC(), in.Now.UTC()
	state.SwitchTimes = appendSwitchTime(state.SwitchTimes, in.Now.UTC())
	observation := in.observation(state.Sequence, "no-healthy-candidate", previous, -1, true, false)
	decision.Action, decision.Position, decision.NewState, decision.Observation = ActionBlock, 0, state, &observation
	return decision
}

func (in Input) finish(decision Decision, state domain.EgressSwitchState) (Decision, error) {
	decision.NewState = state
	return decision, nil
}

func (in Input) observation(sequence uint64, reason string, from, to int, blocked, fromBlocked bool) domain.EgressSwitchObservation {
	observation := domain.EgressSwitchObservation{SchemaVersion: domain.EgressSwitchObservationVersion,
		TenantID: in.TenantID, NodeID: in.NodeID, NamespaceID: in.NamespaceID, PlanHash: in.PlanHash, GroupID: in.GroupID,
		Sequence: sequence, ObservedAt: in.Now.UTC().Format(time.RFC3339Nano), Reason: reason, Mode: in.Directive.Mode,
		FromBlocked: fromBlocked}
	observation.FromPosition, observation.FromEgressID = domain.SelectorPosition(from), in.Candidates[from].EgressID
	if blocked {
		observation.Blocked = true
		observation.Evidence = evidence(in.Candidates[from], in.Candidates[from])
		return observation
	}
	observation.ToPosition, observation.ToEgressID = domain.SelectorPosition(to), in.Candidates[to].EgressID
	observation.Evidence = evidence(in.Candidates[from], in.Candidates[to])
	return observation
}

// raise emits an alert only when its kind differs from the last one persisted
// for the group, so a stalled or fixed fault does not repeat every probe
// interval. A changed fault kind still alerts once.
func (in Input) raise(state *domain.EgressSwitchState, kind domain.EgressSwitchAlertKind, position int, reason string) []domain.EgressSwitchAlert {
	if state.AlertKind == kind {
		return nil
	}
	state.AlertKind = kind
	candidate := in.Candidates[position]
	return []domain.EgressSwitchAlert{{SchemaVersion: domain.EgressSwitchAlertVersion, TenantID: in.TenantID,
		NodeID: in.NodeID, NamespaceID: in.NamespaceID, PlanHash: in.PlanHash, GroupID: in.GroupID,
		Sequence: state.Sequence + 1, ObservedAt: in.Now.UTC().Format(time.RFC3339Nano), Kind: kind,
		Position: candidate.Position, EgressID: candidate.EgressID, Reason: reason,
		Evidence: evidence(candidate, candidate)}}
}

func evidence(from, to Candidate) domain.EgressSwitchEvidence {
	return domain.EgressSwitchEvidence{FromPhase: from.Phase, FromObservedAt: from.ObservedAt,
		ToPhase: to.Phase, ToObservedAt: to.ObservedAt, FromFailure: from.Failure, ToFailure: to.Failure}
}

func firstHealthy(candidates []Candidate) (int, bool) {
	for index := range candidates {
		if candidates[index].Phase == domain.EgressHealthHealthy {
			return index, true
		}
	}
	return 0, false
}

// higherHealthy returns the best healthy candidate above the current position.
func higherHealthy(candidates []Candidate, current int) (int, bool) {
	for index := range current {
		if candidates[index].Phase == domain.EgressHealthHealthy {
			return index, true
		}
	}
	return 0, false
}

// nextHealthy returns the first healthy candidate in approved order that is not
// the current one.
func nextHealthy(candidates []Candidate, current int) (int, bool) {
	for index := range candidates {
		if index != current && candidates[index].Phase == domain.EgressHealthHealthy {
			return index, true
		}
	}
	return 0, false
}

func appendSwitchTime(times []time.Time, now time.Time) []time.Time {
	times = append(times, now)
	if len(times) > int(domain.EgressSwitchMaxPerLimit) {
		times = times[len(times)-int(domain.EgressSwitchMaxPerLimit):]
	}
	return times
}

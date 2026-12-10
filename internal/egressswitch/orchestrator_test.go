package egressswitch

import (
	"errors"
	"strings"
	"testing"
	"time"

	"switchyard/internal/domain"
)

var (
	testEpoch   = time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	testPlan    = strings.Repeat("a", 64)
	testGroupID = "0123456789abcdef"
)

func autoDirective() domain.EgressSwitchDirective {
	return domain.EgressSwitchDirective{Mode: domain.EgressSwitchAuto, MaxSwitches: 4,
		SwitchWindow: 10 * time.Minute, Cooldown: 120 * time.Second}
}

func fixedDirective() domain.EgressSwitchDirective {
	directive := autoDirective()
	directive.Mode = domain.EgressSwitchFixed
	return directive
}

func candidate(position int, egress string, phase domain.EgressHealthPhase, at time.Time) Candidate {
	return Candidate{Position: domain.SelectorPosition(position), EgressID: egress, Phase: phase,
		ObservedAt: at, Failure: failureFor(phase)}
}

func failureFor(phase domain.EgressHealthPhase) domain.EgressProbeFailure {
	if phase == domain.EgressHealthDown {
		return domain.EgressProbeTimedOut
	}
	return domain.EgressProbeNoFailure
}

func baseInput(directive domain.EgressSwitchDirective, at time.Time, candidates ...Candidate) Input {
	return Input{TenantID: "tenant", NodeID: "node", NamespaceID: "root", PlanHash: testPlan,
		GroupID: testGroupID, Directive: directive, Candidates: candidates, Now: at}
}

// stateAt builds a state that already selected position at the given time.
func stateAt(position int, since time.Time) domain.EgressSwitchState {
	return domain.EgressSwitchState{GroupID: testGroupID, PlanHash: testPlan,
		Position: domain.SelectorPosition(position), Since: since, Sequence: 1}
}

// tableStep is one clock tick in a scripted decision sequence.
type tableStep struct {
	at         time.Duration
	phase      domain.EgressHealthPhase
	at2        domain.EgressHealthPhase // optional second candidate phase
	pin        *domain.EgressSwitchPin
	wantAction Action
	wantPos    int
	wantAlert  domain.EgressSwitchAlertKind
	wantObs    bool
}

func TestDecideFollowsTheDirectorRules(t *testing.T) {
	for _, test := range []struct {
		name      string
		directive domain.EgressSwitchDirective
		steps     []tableStep
	}{
		{"down switches to the next healthy candidate", autoDirective(), []tableStep{
			{phase: domain.EgressHealthDown, at2: domain.EgressHealthHealthy, wantAction: ActionSwitch, wantPos: 1, wantObs: true},
		}},
		{"suspect keeps the current candidate", autoDirective(), []tableStep{
			{phase: domain.EgressHealthSuspect, at2: domain.EgressHealthHealthy, wantAction: ActionNone, wantPos: 0},
		}},
		{"suspect past the stall threshold alerts once", autoDirective(), []tableStep{
			{phase: domain.EgressHealthSuspect, at2: domain.EgressHealthHealthy, wantAction: ActionNone, wantPos: 0},
			{phase: domain.EgressHealthSuspect, at2: domain.EgressHealthHealthy, at: 6 * time.Minute, wantAction: ActionNone, wantPos: 0, wantAlert: domain.EgressSwitchSuspectStalled},
			{phase: domain.EgressHealthSuspect, at2: domain.EgressHealthHealthy, at: 7 * time.Minute, wantAction: ActionNone, wantPos: 0},
		}},
		{"recovering keeps serving and does not switch again", autoDirective(), []tableStep{
			{phase: domain.EgressHealthRecovering, at2: domain.EgressHealthHealthy, wantAction: ActionNone, wantPos: 0},
		}},
		{"fixed mode never switches on a fault", fixedDirective(), []tableStep{
			{phase: domain.EgressHealthDown, at2: domain.EgressHealthHealthy, wantAction: ActionNone, wantPos: 0, wantAlert: domain.EgressSwitchFixedFault},
		}},
		{"all candidates down blocks", autoDirective(), []tableStep{
			{phase: domain.EgressHealthDown, at2: domain.EgressHealthDown, wantAction: ActionBlock, wantPos: 0, wantAlert: domain.EgressSwitchAllFaulted, wantObs: true},
		}},
		{"a healthy candidate restores a blocked group", autoDirective(), []tableStep{
			{phase: domain.EgressHealthHealthy, at2: domain.EgressHealthDown, wantAction: ActionSwitch, wantPos: 0, wantObs: true},
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			state := stateAt(0, testEpoch)
			if test.steps[0].at == 0 && test.name == "a healthy candidate restores a blocked group" {
				state.Blocked, state.Position = true, 0
			}
			current := testEpoch
			for index, step := range test.steps {
				current = current.Add(step.at)
				first, second := step.phase, step.at2
				if second == "" {
					second = domain.EgressHealthHealthy
				}
				input := baseInput(test.directive, current,
					candidate(0, "primary", first, current), candidate(1, "backup", second, current))
				input.State = state
				decision, err := Decide(input)
				if err != nil {
					t.Fatalf("step %d: %v", index, err)
				}
				if decision.Action != step.wantAction || int(decision.Position) != step.wantPos {
					t.Fatalf("step %d: action %s at %d, want %s at %d", index, decision.Action, decision.Position, step.wantAction, step.wantPos)
				}
				if (decision.Observation != nil) != step.wantObs {
					t.Fatalf("step %d: observation %+v, want present=%v", index, decision.Observation, step.wantObs)
				}
				if step.wantAlert == "" {
					if len(decision.Alerts) != 0 {
						t.Fatalf("step %d: unexpected alert %+v", index, decision.Alerts)
					}
				} else if len(decision.Alerts) != 1 || decision.Alerts[0].Kind != step.wantAlert {
					t.Fatalf("step %d: alerts %+v, want %s", index, decision.Alerts, step.wantAlert)
				}
				state = decision.NewState
			}
		})
	}
}

func TestDecideRestoresAfterCooldownOnly(t *testing.T) {
	directive := autoDirective()
	// Primary went down at 0, so the group moved to backup at 0s.
	switchAt := testEpoch
	state := stateAt(1, switchAt)
	state.SwitchedAt = switchAt

	// Primary healthy but the cooldown has not elapsed: stay on backup.
	input := baseInput(directive, switchAt.Add(119*time.Second),
		candidate(0, "primary", domain.EgressHealthHealthy, switchAt.Add(119*time.Second)),
		candidate(1, "backup", domain.EgressHealthHealthy, switchAt.Add(119*time.Second)))
	input.State = state
	decision, err := Decide(input)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Action != ActionNone || decision.Position != 1 {
		t.Fatalf("returned before the cooldown: %+v", decision)
	}

	// After the cooldown the higher-priority healthy candidate is restored.
	input.Now = switchAt.Add(120 * time.Second)
	decision, err = Decide(input)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Action != ActionSwitch || decision.Position != 0 || decision.Observation == nil ||
		decision.Observation.Reason != "candidate-recovered" {
		t.Fatalf("cooldown expiry did not restore the primary: %+v", decision)
	}
	if decision.Observation.FromEgressID != "backup" || decision.Observation.ToEgressID != "primary" ||
		decision.Observation.Evidence.FromPhase != domain.EgressHealthHealthy ||
		decision.Observation.Evidence.ToPhase != domain.EgressHealthHealthy {
		t.Fatalf("observation lacks the switch evidence: %+v", decision.Observation)
	}
}

func TestDecideDoesNotFlapWithinCooldown(t *testing.T) {
	directive := autoDirective()
	state := stateAt(1, testEpoch)
	state.SwitchedAt = testEpoch
	for elapsed := time.Duration(0); elapsed < 110*time.Second; elapsed += 10 * time.Second {
		now := testEpoch.Add(elapsed)
		// Primary alternates healthy/suspect, backup stays healthy: the group
		// must not move before the cooldown.
		phase := domain.EgressHealthHealthy
		if elapsed/10%2 == 0 {
			phase = domain.EgressHealthSuspect
		}
		input := baseInput(directive, now, candidate(0, "primary", phase, now), candidate(1, "backup", domain.EgressHealthHealthy, now))
		input.State = state
		decision, err := Decide(input)
		if err != nil {
			t.Fatal(err)
		}
		if decision.Action != ActionNone {
			t.Fatalf("flapped at %s: %+v", elapsed, decision)
		}
		state = decision.NewState
	}
}

// TestDecideEnforcesSwitchCap drives a flapping primary with the cooldown
// disabled: each round wants to move, and the cap must stop it after the
// allowed number of moves inside the window.
func TestDecideEnforcesSwitchCap(t *testing.T) {
	directive := autoDirective()
	directive.MaxSwitches = 2
	directive.Cooldown = 0
	state := stateAt(0, testEpoch)
	now := testEpoch
	switches, limited := 0, 0
	for range 6 {
		now = now.Add(time.Minute)
		// Whichever candidate currently carries traffic fails, so every
		// round wants to move and only the cap can stop it.
		primary, backup := domain.EgressHealthDown, domain.EgressHealthHealthy
		if state.Position == 1 {
			primary, backup = domain.EgressHealthHealthy, domain.EgressHealthDown
		}
		input := baseInput(directive, now, candidate(0, "primary", primary, now),
			candidate(1, "backup", backup, now))
		input.State = state
		decision, err := Decide(input)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case decision.Action == ActionSwitch:
			switches++
			if switches > 2 {
				t.Fatalf("cap allowed switch %d", switches)
			}
		case len(decision.Alerts) == 1 && decision.Alerts[0].Kind == domain.EgressSwitchRateLimited:
			limited++
			if decision.Action != ActionNone || decision.Position != state.Position {
				t.Fatalf("rate-limited round moved the group: %+v", decision)
			}
		default:
			t.Fatalf("round at %s made no expected decision: %+v", now, decision)
		}
		state = decision.NewState
	}
	if switches != 2 || limited == 0 {
		t.Fatalf("cap allowed %d switches and %d limited rounds, want 2 and some", switches, limited)
	}
}

func TestDecideIgnoresCapWhenRestoringFromBlock(t *testing.T) {
	directive := autoDirective()
	directive.MaxSwitches = 1
	state := stateAt(0, testEpoch)
	state.Blocked, state.Position, state.Sequence = true, 0, 5
	state.SwitchTimes = []time.Time{testEpoch.Add(-time.Minute)}
	now := testEpoch.Add(time.Minute)
	input := baseInput(directive, now, candidate(0, "primary", domain.EgressHealthHealthy, now),
		candidate(1, "backup", domain.EgressHealthDown, now))
	input.State = state
	decision, err := Decide(input)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Action != ActionSwitch || decision.NewState.Blocked || decision.NewState.Position != 0 {
		t.Fatalf("blocked group did not restore: %+v", decision)
	}
}

func TestDecideSkipsUnavailableCandidate(t *testing.T) {
	directive := autoDirective()
	state := stateAt(0, testEpoch)
	now := testEpoch
	input := baseInput(directive, now,
		candidate(0, "primary", domain.EgressHealthDown, now),
		candidate(1, "backup", domain.EgressHealthDown, now),
		candidate(2, "tertiary", domain.EgressHealthHealthy, now))
	input.State = state
	decision, err := Decide(input)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Position != 2 || decision.Observation == nil || decision.Observation.ToEgressID != "tertiary" {
		t.Fatalf("did not skip the unavailable middle candidate: %+v", decision)
	}
}

func TestDecideHonoursPinnedCandidate(t *testing.T) {
	directive := autoDirective()
	state := stateAt(0, testEpoch)
	state.Pin = &domain.EgressSwitchPin{GroupID: testGroupID, Position: 1, PlanHash: testPlan, IssuedAt: testEpoch}
	now := testEpoch
	input := baseInput(directive, now, candidate(0, "primary", domain.EgressHealthDown, now),
		candidate(1, "backup", domain.EgressHealthDown, now))
	input.State = state
	input.Pin = &domain.EgressSwitchPin{GroupID: testGroupID, Position: 1, PlanHash: testPlan, IssuedAt: testEpoch}
	decision, err := Decide(input)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Action != ActionNone || len(decision.Alerts) != 1 || decision.Alerts[0].Kind != domain.EgressSwitchPinnedFault {
		t.Fatalf("pin did not hold a faulted candidate: %+v", decision)
	}
}

func TestDecideNeverFallsBackToADefaultRoute(t *testing.T) {
	directive := autoDirective()
	state := stateAt(0, testEpoch)
	now := testEpoch
	input := baseInput(directive, now, candidate(0, "primary", domain.EgressHealthDown, now),
		candidate(1, "backup", domain.EgressHealthSuspect, now))
	input.State = state
	decision, err := Decide(input)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Action != ActionBlock || decision.Observation == nil || !decision.Observation.Blocked ||
		decision.Observation.ToEgressID != "" || decision.NewState.Blocked == false {
		t.Fatalf("all-unavailable group was not blocked: %+v", decision)
	}
}

func TestDecideRefusesForeignOrInvalidState(t *testing.T) {
	directive := autoDirective()
	now := testEpoch
	candidates := []Candidate{candidate(0, "primary", domain.EgressHealthHealthy, now), candidate(1, "backup", domain.EgressHealthHealthy, now)}
	for _, test := range []struct {
		name  string
		input func() Input
	}{
		{"state from another plan", func() Input {
			input := baseInput(directive, now, candidates...)
			input.State = stateAt(0, now)
			input.State.PlanHash = strings.Repeat("b", 64)
			return input
		}},
		{"position outside the plan", func() Input {
			input := baseInput(directive, now, candidates...)
			input.State = stateAt(2, now)
			return input
		}},
		{"missing directive", func() Input {
			input := baseInput(directive, now, candidates...)
			input.Directive = domain.EgressSwitchDirective{}
			return input
		}},
		{"one candidate", func() Input {
			input := baseInput(directive, now, candidates[0])
			input.State = stateAt(0, now)
			return input
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := Decide(test.input()); !errors.Is(err, ErrEgressSwitch) {
				t.Fatalf("invalid input accepted: %v", err)
			}
		})
	}
}

func TestDecideNewStateIsAPersistableRecord(t *testing.T) {
	now := testEpoch
	input := baseInput(autoDirective(), now, candidate(0, "primary", domain.EgressHealthDown, now),
		candidate(1, "backup", domain.EgressHealthHealthy, now))
	decision, err := Decide(input)
	if err != nil {
		t.Fatal(err)
	}
	if !decision.NewState.ValidFor(testPlan, 2) {
		t.Fatalf("persisted state is invalid: %+v", decision.NewState)
	}
	if decision.Observation.Sequence != decision.NewState.Sequence || decision.Observation.Sequence != 2 {
		t.Fatalf("observation sequence does not match the state: %+v", decision.Observation)
	}
	// The first state starts at the published position and has no history.
	unchanged := baseInput(autoDirective(), now, candidate(0, "primary", domain.EgressHealthHealthy, now),
		candidate(1, "backup", domain.EgressHealthHealthy, now))
	decision, err = Decide(unchanged)
	if err != nil || !decision.NewState.ValidFor(testPlan, 2) || decision.Action != ActionNone {
		t.Fatalf("initial healthy group is not persistable: %+v %v", decision, err)
	}
}

func TestDecidePinMovesTheSelectorAndIgnoresCooldown(t *testing.T) {
	at := testEpoch
	base := func() Input {
		return baseInput(autoDirective(), at, candidate(0, "direct", domain.EgressHealthHealthy, at),
			candidate(1, "proxy", domain.EgressHealthHealthy, at))
	}
	pin := &domain.EgressSwitchPin{GroupID: testGroupID, Position: 1, PlanHash: testPlan, IssuedAt: at}
	in := base()
	in.Pin = pin
	decision, err := Decide(in)
	if err != nil || decision.Action != ActionSwitch || decision.Position != 1 || decision.NewState.Pin == nil ||
		len(decision.NewState.SwitchTimes) != 1 {
		t.Fatalf("a healthy pin did not move the selector: %+v %v", decision, err)
	}
	// The pin overrides the cooldown: a later restore must not fight it.
	in.State = decision.NewState
	in.Now = at.Add(time.Second)
	if decision, err = Decide(in); err != nil || decision.Action != ActionNone || decision.NewState.Position != 1 {
		t.Fatalf("the pin was overridden: %+v %v", decision, err)
	}
	// Clearing the pin and returning to automatic drops the pin without
	// moving before the cooldown, then restores the higher candidate after it.
	in.Pin = nil
	in.Now = at.Add(10 * time.Second)
	if decision, err = Decide(in); err != nil || decision.NewState.Pin != nil || decision.Action != ActionNone {
		t.Fatalf("clearing the pin moved the selector early: %+v %v", decision, err)
	}
	in.State = decision.NewState
	in.Now = at.Add(2 * time.Minute)
	if decision, err = Decide(in); err != nil || decision.Action != ActionSwitch || decision.Position != 0 {
		t.Fatalf("the cleared pin did not fall back after the cooldown: %+v %v", decision, err)
	}
}

func TestDecideRefusesAPinFromAnotherPlan(t *testing.T) {
	at := testEpoch
	in := baseInput(autoDirective(), at, candidate(0, "direct", domain.EgressHealthHealthy, at),
		candidate(1, "proxy", domain.EgressHealthHealthy, at))
	in.Pin = &domain.EgressSwitchPin{GroupID: testGroupID, Position: 1, PlanHash: strings.Repeat("b", 64), IssuedAt: at}
	if _, err := Decide(in); !errors.Is(err, ErrEgressSwitch) {
		t.Fatalf("a pin from another plan was accepted: %v", err)
	}
	// A pin only moves onto a provable candidate; a faulted pin alerts.
	in.Pin.PlanHash = testPlan
	in.Candidates = []Candidate{candidate(0, "direct", domain.EgressHealthHealthy, at),
		candidate(1, "proxy", domain.EgressHealthDown, at)}
	decision, err := Decide(in)
	if err != nil || decision.Action != ActionNone || len(decision.Alerts) != 1 ||
		decision.Alerts[0].Kind != domain.EgressSwitchPinnedFault {
		t.Fatalf("a faulted pin did not alert without moving: %+v %v", decision, err)
	}
}

func TestDecidePinRespectsTheSwitchCap(t *testing.T) {
	at := testEpoch
	in := baseInput(domain.EgressSwitchDirective{Mode: domain.EgressSwitchAuto, MaxSwitches: 1,
		SwitchWindow: time.Hour, Cooldown: 0}, at, candidate(0, "direct", domain.EgressHealthHealthy, at),
		candidate(1, "proxy", domain.EgressHealthHealthy, at))
	in.Pin = &domain.EgressSwitchPin{GroupID: testGroupID, Position: 1, PlanHash: testPlan, IssuedAt: at}
	state := stateAt(0, at)
	state.Sequence, state.SwitchTimes = 3, []time.Time{at.Add(-time.Minute)}
	in.State = state
	decision, err := Decide(in)
	if err != nil || decision.Action != ActionNone || len(decision.Alerts) != 1 ||
		decision.Alerts[0].Kind != domain.EgressSwitchRateLimited {
		t.Fatalf("the pin bypassed the switch cap: %+v %v", decision, err)
	}
}

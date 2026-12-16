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
		GroupID: testGroupID, Directive: directive, Candidates: candidates, Now: at, Initial: 0}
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

	// Primary recovered at 0s; before the cooldown has elapsed since that
	// recovery the group stays on backup.
	recovered := func(at time.Time) Candidate {
		c := candidate(0, "primary", domain.EgressHealthHealthy, at)
		c.ChangedAt = switchAt
		return c
	}
	input := baseInput(directive, switchAt.Add(119*time.Second),
		recovered(switchAt.Add(119*time.Second)),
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
	input.Candidates[0] = recovered(input.Now)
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
			// Entering the cap condition alerts once, and the group stays.
			limited++
			if decision.Action != ActionNone || decision.Position != state.Position {
				t.Fatalf("rate-limited round moved the group: %+v", decision)
			}
		case len(decision.Alerts) == 0 && decision.NewState.InAlert(domain.EgressSwitchRateLimited):
			// The same condition lasting another round is silent, so the
			// control plane never receives the same alert twice.
			if decision.Action != ActionNone || decision.Position != state.Position {
				t.Fatalf("a sustained cap moved the group: %+v", decision)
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

// A version may install a candidate other than 0. The first persisted state
// must start there, or the node would silently move every group to position 0
// on its first round.
func TestDecideStartsAtThePublishedInitialPosition(t *testing.T) {
	now := testEpoch
	input := baseInput(autoDirective(), now, candidate(0, "direct", domain.EgressHealthHealthy, now),
		candidate(1, "proxy", domain.EgressHealthHealthy, now))
	input.Initial = 1
	decision, err := Decide(input)
	if err != nil {
		t.Fatal(err)
	}
	// Initial 1 with candidate 0 down must not move: the group already serves
	// the only healthy candidate, and reporting a switch here would be a
	// fabricated record of a move that never happened.
	input.Candidates = []Candidate{candidate(0, "direct", domain.EgressHealthDown, now),
		candidate(1, "proxy", domain.EgressHealthHealthy, now)}
	if decision, err = Decide(input); err != nil || decision.Action != ActionNone ||
		decision.NewState.Position != 1 || decision.Observation != nil {
		t.Fatalf("the group moved away from its healthy initial: %+v %v", decision, err)
	}
	// Initial 0 still starts at 0 when nothing faulted.
	input.Initial = 0
	input.Candidates = []Candidate{candidate(0, "direct", domain.EgressHealthHealthy, now),
		candidate(1, "proxy", domain.EgressHealthHealthy, now)}
	if decision, err = Decide(input); err != nil || decision.NewState.Position != 0 || decision.Observation != nil {
		t.Fatalf("initial 0 did not start at 0: %+v %v", decision, err)
	}
	// An initial position outside the approved set is refused.
	input.Initial = 5
	if _, err := Decide(input); !errors.Is(err, ErrEgressSwitch) {
		t.Fatalf("an unapproved initial position was accepted: %v", err)
	}
}

// The director's rule: the same alert condition lasting several rounds alerts
// once, and re-entering it after recovery alerts again. Every alert must carry
// a distinct, increasing sequence, because the control plane refuses duplicates.
func TestDecideAlertsOncePerConditionEntry(t *testing.T) {
	directive := autoDirective()
	state := stateAt(1, testEpoch)
	now := testEpoch
	// Fixed mode: the current candidate faults, recovers, then faults again.
	directive.Mode = domain.EgressSwitchFixed
	sequences := map[uint64]bool{}
	fault := func(at time.Time) Decision {
		t.Helper()
		input := baseInput(directive, at, candidate(0, "primary", domain.EgressHealthHealthy, at),
			candidate(1, "backup", domain.EgressHealthDown, at))
		input.State = state
		decision, err := Decide(input)
		if err != nil {
			t.Fatal(err)
		}
		state = decision.NewState
		return decision
	}
	recover := func(at time.Time) {
		t.Helper()
		input := baseInput(directive, at, candidate(0, "primary", domain.EgressHealthHealthy, at),
			candidate(1, "backup", domain.EgressHealthHealthy, at))
		input.State = state
		decision, err := Decide(input)
		if err != nil {
			t.Fatal(err)
		}
		state = decision.NewState
	}
	if decision := fault(now); len(decision.Alerts) != 1 || decision.Alerts[0].Kind != domain.EgressSwitchFixedFault {
		t.Fatalf("the first fault did not alert: %+v", decision)
	} else {
		sequences[decision.Alerts[0].Sequence] = true
	}
	// The same condition in the next round is silent.
	if decision := fault(now.Add(10 * time.Second)); len(decision.Alerts) != 0 {
		t.Fatalf("a sustained fault alerted twice: %+v", decision.Alerts)
	}
	recover(now.Add(20 * time.Second))
	if state.InAlert(domain.EgressSwitchFixedFault) {
		t.Fatalf("recovery kept the fault condition: %+v", state.AlertKinds)
	}
	decision := fault(now.Add(30 * time.Second))
	if len(decision.Alerts) != 1 || decision.Alerts[0].Kind != domain.EgressSwitchFixedFault {
		t.Fatalf("re-entering the fault did not alert: %+v", decision)
	}
	if sequences[decision.Alerts[0].Sequence] {
		t.Fatalf("the second alert reused sequence %d", decision.Alerts[0].Sequence)
	}
}

func TestDecideRefusesAnInvalidPinWithoutStoppingTheGroup(t *testing.T) {
	now := testEpoch
	input := baseInput(autoDirective(), now, candidate(0, "primary", domain.EgressHealthDown, now),
		candidate(1, "backup", domain.EgressHealthHealthy, now))
	input.PinRejected = true
	decision, err := Decide(input)
	if err != nil {
		t.Fatalf("a stale pin stopped the group: %v", err)
	}
	// One alert, and the group still protects itself by switching.
	if len(decision.Alerts) != 1 || decision.Alerts[0].Kind != domain.EgressSwitchPinRejected {
		t.Fatalf("the rejected pin did not alert: %+v", decision.Alerts)
	}
	if decision.Action != ActionSwitch || decision.Position != 1 || decision.NewState.Pin != nil {
		t.Fatalf("the group did not run under its directive: %+v", decision)
	}
	// The same rejection alerts once, not every round.
	input.State = decision.NewState
	if decision, err = Decide(input); err != nil || len(decision.Alerts) != 0 {
		t.Fatalf("the rejection repeated: %+v %v", decision.Alerts, err)
	}
}

// A candidate that was down for a long time must be proven healthy for the
// full cooldown before the group returns to it: the cooldown starts at its
// recovery, not at the previous move.
func TestDecideCooldownStartsAtRecoveryNotAtTheMove(t *testing.T) {
	directive := autoDirective()
	// The group moved to backup an hour ago, so the old rule would return at once.
	state := stateAt(1, testEpoch)
	state.SwitchedAt = testEpoch
	now := testEpoch.Add(time.Hour)
	recovered := candidate(0, "primary", domain.EgressHealthHealthy, now.Add(-30*time.Second))
	recovered.ChangedAt = now.Add(-30 * time.Second)
	input := baseInput(directive, now, recovered,
		candidate(1, "backup", domain.EgressHealthHealthy, now))
	input.State = state
	decision, err := Decide(input)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Action != ActionNone || decision.Position != 1 {
		t.Fatalf("returned before the candidate's own cooldown: %+v", decision)
	}
	// Once the candidate has been healthy for the full cooldown it returns.
	input.Now = now.Add(90 * time.Second)
	input.Candidates[0] = candidate(0, "primary", domain.EgressHealthHealthy, input.Now)
	input.Candidates[0].ChangedAt = now.Add(-30 * time.Second)
	if decision, err = Decide(input); err != nil || decision.Action != ActionSwitch || decision.Position != 0 {
		t.Fatalf("the recovered candidate was not restored: %+v %v", decision, err)
	}
}

// A pin onto a candidate that is not proven healthy, while the current one is
// down, must alert instead of silently doing nothing.
func TestDecidePinnedUnprovenCandidateAlertsWhenTheCurrentIsDown(t *testing.T) {
	now := testEpoch
	state := stateAt(0, now)
	pin := &domain.EgressSwitchPin{GroupID: testGroupID, Position: 1, PlanHash: testPlan, IssuedAt: now}
	input := baseInput(autoDirective(), now, candidate(0, "primary", domain.EgressHealthDown, now),
		candidate(1, "backup", domain.EgressHealthSuspect, now))
	input.State, input.Pin = state, pin
	decision, err := Decide(input)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Action != ActionNone || len(decision.Alerts) != 1 ||
		decision.Alerts[0].Kind != domain.EgressSwitchPinnedFault {
		t.Fatalf("a pin onto an unproven candidate did not alert: %+v", decision)
	}
}

// A pin move is an explicit choice, not a stall: moving the selector clears
// the suspect timer that belonged to the previous candidate.
func TestDecidePinMoveClearsTheSuspectTimer(t *testing.T) {
	now := testEpoch
	state := stateAt(0, now)
	state.SuspectSince = now.Add(-time.Hour)
	pin := &domain.EgressSwitchPin{GroupID: testGroupID, Position: 1, PlanHash: testPlan, IssuedAt: now}
	input := baseInput(autoDirective(), now, candidate(0, "primary", domain.EgressHealthHealthy, now),
		candidate(1, "backup", domain.EgressHealthHealthy, now))
	input.State, input.Pin = state, pin
	decision, err := Decide(input)
	if err != nil || decision.Action != ActionSwitch {
		t.Fatalf("the pin did not move: %+v %v", decision, err)
	}
	if !decision.NewState.SuspectSince.IsZero() {
		t.Fatalf("the pin move kept a stale suspect timer: %+v", decision.NewState.SuspectSince)
	}
}

// Lifting a managed block must not report a switch from position 0: the
// previous state carried no traffic at all.
func TestDecideBlockLiftHasNoSourceEgress(t *testing.T) {
	now := testEpoch
	state := domain.EgressSwitchState{GroupID: testGroupID, PlanHash: testPlan, Blocked: true,
		Since: now.Add(-time.Minute), SwitchedAt: now.Add(-time.Minute), Sequence: 2,
		SwitchTimes: []time.Time{now.Add(-time.Minute)}}
	input := baseInput(autoDirective(), now, candidate(0, "primary", domain.EgressHealthHealthy, now),
		candidate(1, "backup", domain.EgressHealthHealthy, now))
	input.State = state
	decision, err := Decide(input)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Action != ActionSwitch || decision.Observation == nil {
		t.Fatalf("the block was not lifted: %+v", decision)
	}
	if !decision.Observation.FromBlocked || decision.Observation.FromEgressID != "" ||
		decision.Observation.FromPosition != 0 || decision.Observation.ToEgressID != "primary" {
		t.Fatalf("the lift reported a source egress: %+v", decision.Observation)
	}
}

// D5: fixed mode with an expired pin and a fault must alert once per
// condition, not flood every round, and the conditions must not clear each
// other.
func TestDecideAlertsPerConditionWithoutFlooding(t *testing.T) {
	fixed := fixedDirective()
	state := stateAt(1, testEpoch)
	now := testEpoch
	pin := &domain.EgressSwitchPin{GroupID: testGroupID, Position: 1, PlanHash: testPlan, IssuedAt: now}
	// The pinned candidate faults while fixed mode forbids switching; the
	// operator choice is still pinned, and the pin's own expiry does not
	// invent a second condition.
	input := func(at time.Time) Input {
		in := baseInput(fixed, at, candidate(0, "primary", domain.EgressHealthHealthy, at),
			candidate(1, "backup", domain.EgressHealthDown, at))
		in.State, in.Pin = state, pin
		return in
	}
	alerts := 0
	for round := range 5 {
		decision, err := Decide(input(now.Add(time.Duration(round) * 10 * time.Second)))
		if err != nil {
			t.Fatal(err)
		}
		alerts += len(decision.Alerts)
		state = decision.NewState
	}
	if alerts != 1 {
		t.Fatalf("a sustained pinned fault alerted %d times", alerts)
	}
	// Recovering the pin clears only its own condition.
	recovered := baseInput(fixed, now.Add(time.Minute), candidate(0, "primary", domain.EgressHealthHealthy, now),
		candidate(1, "backup", domain.EgressHealthHealthy, now))
	recovered.State, recovered.Pin = state, pin
	decision, err := Decide(recovered)
	if err != nil {
		t.Fatal(err)
	}
	if decision.NewState.InAlert(domain.EgressSwitchPinnedFault) {
		t.Fatalf("recovery kept the pinned fault: %+v", decision.NewState.AlertKinds)
	}
}

// N9: a block may keep the operator's pin, and a returning candidate lifts
// the block straight onto that choice.
func TestDecideBlockKeepsPinAndResumesOnIt(t *testing.T) {
	now := testEpoch
	pin := &domain.EgressSwitchPin{GroupID: testGroupID, Position: 1, PlanHash: testPlan, IssuedAt: now}
	state := domain.EgressSwitchState{GroupID: testGroupID, PlanHash: testPlan, Blocked: true,
		Since: now, Sequence: 3, SwitchTimes: []time.Time{now}, Pin: pin}
	input := baseInput(autoDirective(), now, candidate(0, "primary", domain.EgressHealthDown, now),
		candidate(1, "backup", domain.EgressHealthHealthy, now))
	input.State = state
	decision, err := Decide(input)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Action != ActionSwitch || decision.Position != 1 || decision.Observation == nil ||
		!decision.Observation.FromBlocked {
		t.Fatalf("the pin did not resume the blocked group: %+v", decision)
	}
}

func TestDecidePinnedFaultAlertsAgainAfterRelease(t *testing.T) {
	in := baseInput(fixedDirective(), testEpoch,
		candidate(0, "primary", domain.EgressHealthHealthy, testEpoch),
		candidate(1, "backup", domain.EgressHealthDown, testEpoch))
	pin := &domain.EgressSwitchPin{GroupID: testGroupID, PlanHash: testPlan, Position: 1, IssuedAt: testEpoch}
	in.Pin = pin
	first, err := Decide(in)
	if err != nil || len(first.Alerts) != 1 || first.Alerts[0].Kind != domain.EgressSwitchPinnedFault {
		t.Fatalf("first pin fault did not alert: %+v %v", first.Alerts, err)
	}
	in.Pin, in.State, in.Now = nil, first.NewState, testEpoch.Add(time.Second)
	released, err := Decide(in)
	if err != nil || released.NewState.Pin != nil || released.NewState.InAlert(domain.EgressSwitchPinnedFault) {
		t.Fatalf("release did not clear the fault: %+v %v", released.NewState, err)
	}
	if !in.State.InAlert(domain.EgressSwitchPinnedFault) {
		t.Fatal("release mutated the previous state's alert set")
	}
	in.Pin, in.State, in.Now = pin, released.NewState, testEpoch.Add(2*time.Second)
	again, err := Decide(in)
	if err != nil || len(again.Alerts) != 1 || again.Alerts[0].Kind != domain.EgressSwitchPinnedFault {
		t.Fatalf("repinned fault did not alert again: %+v %v", again.Alerts, err)
	}
}

package egressswitch

import (
	"testing"
	"time"

	"switchyard/internal/domain"
)

func ceilingDirective(position int) domain.EgressSwitchDirective {
	directive := autoDirective()
	ceiling := domain.SelectorPosition(position)
	directive.Ceiling = &ceiling
	return directive
}

// ceilingInput builds a three candidate group: 0 highest priority, 2 lowest.
func ceilingInput(directive domain.EgressSwitchDirective, now time.Time, state domain.EgressSwitchState,
	phases ...domain.EgressHealthPhase,
) Input {
	var candidates []Candidate
	for index, phase := range phases {
		c := candidate(index, []string{"jp", "us", "warp"}[index], phase, now)
		c.ChangedAt = testEpoch
		candidates = append(candidates, c)
	}
	input := baseInput(directive, now, candidates...)
	input.State = state
	return input
}

func decide(t *testing.T, input Input) Decision {
	t.Helper()
	decision, err := Decide(input)
	if err != nil {
		t.Fatal(err)
	}
	return decision
}

const (
	healthy = domain.EgressHealthHealthy
	down    = domain.EgressHealthDown
)

func TestCeilingNeverSelectsAHealthyCandidateAboveIt(t *testing.T) {
	now := testEpoch.Add(time.Hour)
	// Serving the ceiling, every higher candidate healthy: no move upward.
	decision := decide(t, ceilingInput(ceilingDirective(1), now, stateAt(1, testEpoch), healthy, healthy, healthy))
	if decision.Action != ActionNone || decision.Position != 1 {
		t.Fatalf("ceiling group moved: %+v", decision)
	}
	// The ceiling candidate fails: the next one after it is used, not the healthy one above.
	decision = decide(t, ceilingInput(ceilingDirective(1), now, stateAt(1, testEpoch), healthy, down, healthy))
	if decision.Action != ActionSwitch || decision.Position != 2 || decision.Observation.Reason != "candidate-down" {
		t.Fatalf("failed ceiling did not fall to the next tier: %+v", decision)
	}
}

func TestCeilingFailureWithOnlyHigherCandidatesHealthyBlocks(t *testing.T) {
	now := testEpoch.Add(time.Hour)
	decision := decide(t, ceilingInput(ceilingDirective(1), now, stateAt(2, testEpoch), healthy, down, down))
	if decision.Action != ActionBlock || !decision.NewState.InAlert(domain.EgressSwitchAllFaulted) {
		t.Fatalf("candidate above the ceiling was used: %+v", decision)
	}
}

func TestCeilingRecoveryReturnsAfterCooldownOnly(t *testing.T) {
	// Serving tier 2 after the ceiling (1) failed. The ceiling recovers just now.
	now := testEpoch.Add(time.Hour)
	input := ceilingInput(ceilingDirective(1), now, stateAt(2, testEpoch), healthy, healthy, healthy)
	input.Candidates[1].ChangedAt = now.Add(-30 * time.Second)
	if decision := decide(t, input); decision.Action != ActionNone {
		t.Fatalf("returned before the cooldown: %+v", decision)
	}
	input = ceilingInput(ceilingDirective(1), now, stateAt(2, testEpoch), healthy, healthy, healthy)
	input.Candidates[1].ChangedAt = now.Add(-3 * time.Minute)
	decision := decide(t, input)
	if decision.Action != ActionSwitch || decision.Position != 1 || decision.Observation.Reason != "candidate-recovered" {
		t.Fatalf("did not return to the ceiling, or went above it: %+v", decision)
	}
}

func TestCeilingChangeReevaluatesImmediately(t *testing.T) {
	now := testEpoch.Add(time.Hour)
	// Ceiling set below the served candidate: leave it at once even though it is healthy.
	decision := decide(t, ceilingInput(ceilingDirective(1), now, stateAt(0, testEpoch), healthy, healthy, healthy))
	if decision.Action != ActionSwitch || decision.Position != 1 || decision.Observation.Reason != "ceiling-changed" {
		t.Fatalf("ceiling did not move the group: %+v", decision)
	}
	// It skips an unhealthy candidate at the ceiling.
	decision = decide(t, ceilingInput(ceilingDirective(1), now, stateAt(0, testEpoch), healthy, down, healthy))
	if decision.Action != ActionSwitch || decision.Position != 2 {
		t.Fatalf("ceiling move picked an unhealthy candidate: %+v", decision)
	}
	// No eligible candidate is healthy: the group is blocked, not left on a higher one.
	decision = decide(t, ceilingInput(ceilingDirective(2), now, stateAt(0, testEpoch), healthy, healthy, down))
	if decision.Action != ActionBlock {
		t.Fatalf("group stayed above the ceiling: %+v", decision)
	}
	// Removing the ceiling returns to the top candidate by the normal recovery rule.
	decision = decide(t, ceilingInput(autoDirective(), now, stateAt(2, testEpoch), healthy, healthy, healthy))
	if decision.Action != ActionSwitch || decision.Position != 0 {
		t.Fatalf("lifted ceiling did not restore the top candidate: %+v", decision)
	}
}

func TestCeilingBlockRestoreUsesFirstHealthyAtOrAfterIt(t *testing.T) {
	now := testEpoch.Add(time.Hour)
	state := stateAt(0, testEpoch)
	state.Blocked = true
	decision := decide(t, ceilingInput(ceilingDirective(1), now, state, healthy, healthy, healthy))
	if decision.Action != ActionSwitch || decision.Position != 1 {
		t.Fatalf("restore from block ignored the ceiling: %+v", decision)
	}
}

func TestCeilingRespectsTheSwitchCap(t *testing.T) {
	now := testEpoch.Add(time.Hour)
	directive := ceilingDirective(1)
	directive.MaxSwitches = 1
	state := stateAt(0, testEpoch)
	state.SwitchTimes = []time.Time{now.Add(-time.Minute)}
	decision := decide(t, ceilingInput(directive, now, state, healthy, healthy, healthy))
	if decision.Action != ActionNone || !decision.NewState.InAlert(domain.EgressSwitchRateLimited) {
		t.Fatalf("ceiling move bypassed the cap: %+v", decision)
	}
}

func TestCeilingNamingNoCandidateIsReportedNotIgnoredSilently(t *testing.T) {
	now := testEpoch.Add(time.Hour)
	// The directive is valid in general, but this version has only three candidates.
	input := ceilingInput(ceilingDirective(5), now, stateAt(0, testEpoch), healthy, healthy, healthy)
	decision := decide(t, input)
	if len(decision.Alerts) != 1 || decision.Alerts[0].Kind != domain.EgressSwitchCeilingRejected ||
		decision.Action != ActionNone {
		t.Fatalf("stale ceiling was not reported: %+v", decision)
	}
	// Reported once; the next round stays quiet while still unhonoured.
	input.State = decision.NewState
	input.Now = now.Add(time.Minute)
	if next := decide(t, input); len(next.Alerts) != 0 || !next.NewState.InAlert(domain.EgressSwitchCeilingRejected) {
		t.Fatalf("stale ceiling alerted twice or cleared: %+v", next)
	}
	// A valid ceiling clears the condition.
	input.Directive = ceilingDirective(1)
	if cleared := decide(t, input); cleared.NewState.InAlert(domain.EgressSwitchCeilingRejected) {
		t.Fatal("alert survived a valid ceiling")
	}
}

func TestCeilingYieldsToAPinAndIsIgnoredInFixedMode(t *testing.T) {
	now := testEpoch.Add(time.Hour)
	input := ceilingInput(ceilingDirective(2), now, stateAt(2, testEpoch), healthy, healthy, healthy)
	input.Pin = &domain.EgressSwitchPin{GroupID: testGroupID, Position: 0, PlanHash: testPlan, IssuedAt: now}
	decision := decide(t, input)
	if decision.Action != ActionSwitch || decision.Position != 0 || decision.Observation.Reason != "operator-pinned" {
		t.Fatalf("pin did not win over the ceiling: %+v", decision)
	}
	fixed := ceilingDirective(2)
	fixed.Mode = domain.EgressSwitchFixed
	if decision := decide(t, ceilingInput(fixed, now, stateAt(0, testEpoch), healthy, healthy, healthy)); decision.Action != ActionNone {
		t.Fatalf("fixed mode moved because of a ceiling: %+v", decision)
	}
}

func TestEgressSwitchDirectiveValidatesTheCeiling(t *testing.T) {
	if !ceilingDirective(3).Valid() {
		t.Fatal("a ceiling inside the candidate bound must be valid")
	}
	if ceilingDirective(int(domain.MaxLinuxRoutedEgresses)).Valid() {
		t.Fatal("a ceiling beyond the candidate bound must be invalid")
	}
}

package egresshealth

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"switchyard/internal/domain"
)

var testEpoch = time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)

// scenarioConfig uses a compressed schedule so table cases stay readable:
// probe every second, three failures declare down, three consecutive
// successes inside ten seconds recover, and five seconds outside healthy is
// the minimum dwell.
func scenarioConfig() domain.EgressProbeConfig {
	return domain.EgressProbeConfig{
		Target:            netip.MustParseAddr("203.0.113.7"),
		Port:              443,
		Path:              "/health",
		Method:            domain.EgressProbeHTTP,
		Interval:          time.Second,
		Timeout:           500 * time.Millisecond,
		FailureThreshold:  3,
		RecoverySuccesses: 3,
		RecoveryWindow:    10 * time.Second,
		MinDwell:          5 * time.Second,
	}
}

type step struct {
	at         time.Duration
	carrier    bool
	reachable  bool
	failure    domain.EgressProbeFailure
	want       domain.EgressHealthPhase
	wantChange bool
}

func (s step) result() domain.EgressProbeResult {
	failure := s.failure
	if !s.carrier && failure == domain.EgressProbeNoFailure {
		failure = domain.EgressProbeCarrierDown
	}
	return domain.EgressProbeResult{ObservedAt: testEpoch.Add(s.at), CarrierUp: s.carrier, Reachable: s.reachable, Latency: 3 * time.Millisecond, Failure: failure}
}

func successes(at time.Duration, n int, want domain.EgressHealthPhase) []step {
	steps := make([]step, 0, n)
	for i := range n {
		steps = append(steps, step{at: at + time.Duration(i)*time.Second, carrier: true, reachable: true, want: want})
	}
	return steps
}

func failures(at time.Duration, n int, want domain.EgressHealthPhase) []step {
	steps := make([]step, 0, n)
	for i := range n {
		steps = append(steps, step{at: at + time.Duration(i)*time.Second, carrier: true, failure: domain.EgressProbeTimedOut, want: want})
	}
	return steps
}

// establishedEgress proves an egress healthy at t=0,1,2s.
func establishedEgress() []step {
	steps := successes(0, 3, domain.EgressHealthSuspect)
	steps[2].want, steps[2].wantChange = domain.EgressHealthHealthy, true
	return steps
}

func newRegistered(t *testing.T, config domain.EgressProbeConfig) *Machine {
	t.Helper()
	m := New()
	if err := m.Register("egress-a", config, testEpoch); err != nil {
		t.Fatal(err)
	}
	return m
}

func feedSteps(t *testing.T, m *Machine, steps []step) {
	t.Helper()
	for index, s := range steps {
		state, transition, err := m.Feed("egress-a", s.result())
		if err != nil {
			t.Fatalf("step %d at %s: %v", index, s.at, err)
		}
		if state.Phase != s.want {
			t.Fatalf("step %d at %s: phase %s, want %s", index, s.at, state.Phase, s.want)
		}
		if (transition != nil) != s.wantChange {
			t.Fatalf("step %d at %s: transition %+v, want change %v", index, s.at, transition, s.wantChange)
		}
		if transition != nil && (transition.From == transition.To || !transition.At.Equal(testEpoch.Add(s.at)) || transition.EgressID != "egress-a") {
			t.Fatalf("step %d at %s: malformed transition %+v", index, s.at, transition)
		}
	}
}

func TestMachineDeclaresFaultAfterConsecutiveFailures(t *testing.T) {
	steps := establishedEgress()
	// Two failures only degrade; the third declares the fault.
	onset := failures(3*time.Second, 3, domain.EgressHealthSuspect)
	onset[0].wantChange = true
	onset[2].want, onset[2].wantChange = domain.EgressHealthDown, true
	runTable(t, append(steps, onset...))
}

func TestMachineRecoversOnlyAfterCountWindowAndDwell(t *testing.T) {
	steps := establishedEgress()
	onset := failures(3*time.Second, 3, domain.EgressHealthSuspect)
	onset[0].wantChange = true
	onset[2].want, onset[2].wantChange = domain.EgressHealthDown, true
	steps = append(steps, onset...)
	// Health was lost at 3s. Successes at 6s,7s,8s satisfy both the count and
	// the five-second dwell, so recovery completes at 8s, not earlier.
	recovery := successes(6*time.Second, 3, domain.EgressHealthRecovering)
	recovery[0].wantChange = true
	recovery[2].want, recovery[2].wantChange = domain.EgressHealthHealthy, true
	runTable(t, append(steps, recovery...))
}

func TestMachineDwellDelaysRecoveryPastSuccessCount(t *testing.T) {
	steps := establishedEgress()
	onset := failures(3*time.Second, 3, domain.EgressHealthSuspect)
	onset[0].wantChange = true
	onset[2].want, onset[2].wantChange = domain.EgressHealthDown, true
	steps = append(steps, onset...)
	// The fault is declared at 5s but health was already lost at 3s, so the
	// dwell expires at 8s. The count alone would recover at 7s.
	early := successes(6*time.Second, 2, domain.EgressHealthRecovering)
	early[0].wantChange = true
	steps = append(steps, early...)
	steps = append(steps, step{at: 8 * time.Second, carrier: true, reachable: true, want: domain.EgressHealthHealthy, wantChange: true})
	runTable(t, steps)
}

func TestMachineJitterDoesNotOscillate(t *testing.T) {
	steps := establishedEgress()
	at := 3 * time.Second
	for range 6 {
		steps = append(steps, step{at: at, carrier: true, failure: domain.EgressProbeTimedOut, want: domain.EgressHealthSuspect, wantChange: at == 3*time.Second})
		at += time.Second
		steps = append(steps, step{at: at, carrier: true, reachable: true, want: domain.EgressHealthSuspect})
		at += time.Second
	}
	m := newRegistered(t, scenarioConfig())
	feedSteps(t, m, steps)
	if state, _ := m.State("egress-a"); state.Phase != domain.EgressHealthSuspect {
		t.Fatalf("alternating evidence produced %s", state.Phase)
	}
}

func TestMachineRecoveryWindowExpiresStaleSuccesses(t *testing.T) {
	config := scenarioConfig()
	config.Interval = 2 * time.Second
	config.RecoveryWindow = 4 * time.Second
	config.MinDwell = 0
	m := newRegistered(t, config)
	feed := func(at time.Duration, reachable bool) domain.EgressHealthPhase {
		t.Helper()
		s := step{at: at, carrier: true, reachable: reachable}
		if !reachable {
			s.failure = domain.EgressProbeTimedOut
		}
		state, _, err := m.Feed("egress-a", s.result())
		if err != nil {
			t.Fatal(err)
		}
		return state.Phase
	}
	for _, at := range []time.Duration{0, 2 * time.Second, 4 * time.Second} {
		feed(at, false)
	}
	if state, _ := m.State("egress-a"); state.Phase != domain.EgressHealthDown {
		t.Fatalf("expected down, got %s", state.Phase)
	}
	for _, at := range []time.Duration{6 * time.Second, 8 * time.Second} {
		if phase := feed(at, true); phase != domain.EgressHealthRecovering {
			t.Fatalf("expected recovering at %s, got %s", at, phase)
		}
	}
	// The successes at 6s and 8s fall outside the four-second window.
	if phase := feed(20*time.Second, true); phase != domain.EgressHealthRecovering {
		t.Fatalf("stale successes counted toward recovery: %s", phase)
	}
	if phase := feed(22*time.Second, true); phase != domain.EgressHealthRecovering {
		t.Fatalf("expected recovering at 22s, got %s", phase)
	}
	if phase := feed(24*time.Second, true); phase != domain.EgressHealthHealthy {
		t.Fatalf("expected healthy at 24s, got %s", phase)
	}
}

func TestMachineCarrierDownIsImmediateAndCarrierUpIsNotProof(t *testing.T) {
	m := newRegistered(t, scenarioConfig())
	feed := func(s step) domain.EgressHealthPhase {
		t.Helper()
		state, _, err := m.Feed("egress-a", s.result())
		if err != nil {
			t.Fatal(err)
		}
		return state.Phase
	}
	if phase := feed(step{at: 0, carrier: true, reachable: true}); phase != domain.EgressHealthSuspect {
		t.Fatalf("carrier up alone proved usability: %s", phase)
	}
	feed(step{at: time.Second, carrier: true, reachable: true})
	if phase := feed(step{at: 2 * time.Second, carrier: true, reachable: true}); phase != domain.EgressHealthHealthy {
		t.Fatalf("expected healthy, got %s", phase)
	}
	if phase := feed(step{at: 3 * time.Second, failure: domain.EgressProbeCarrierUnknown}); phase != domain.EgressHealthDown {
		t.Fatalf("carrier down did not declare a fault at once: %s", phase)
	}
	if phase := feed(step{at: 4 * time.Second, carrier: true, failure: domain.EgressProbeUnreachable}); phase != domain.EgressHealthDown {
		t.Fatalf("carrier up with a failed probe left down: %s", phase)
	}
	// Carrier down resets the failure budget: after it returns, three fresh
	// failures are needed, and the first success while degraded must prove
	// recovery rather than jump straight to healthy.
	feed(step{at: 5 * time.Second, carrier: true, reachable: true})
	if phase := feed(step{at: 6 * time.Second, carrier: true, reachable: true}); phase != domain.EgressHealthRecovering {
		t.Fatalf("expected recovering, got %s", phase)
	}
}

func TestMachineRefusesReorderedAndInvalidEvidence(t *testing.T) {
	m := newRegistered(t, scenarioConfig())
	if _, _, err := m.Feed("egress-a", step{at: 2 * time.Second, carrier: true, reachable: true}.result()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.Feed("egress-a", step{at: time.Second, carrier: true, reachable: true}.result()); !errors.Is(err, ErrEgressHealth) {
		t.Fatalf("out-of-order result accepted: %v", err)
	}
	if _, _, err := m.Feed("egress-a", domain.EgressProbeResult{ObservedAt: testEpoch.Add(3 * time.Second), CarrierUp: true}); !errors.Is(err, ErrEgressHealth) {
		t.Fatalf("invalid result accepted: %v", err)
	}
	if _, _, err := m.Feed("missing", step{at: 3 * time.Second, carrier: true, reachable: true}.result()); !errors.Is(err, ErrEgressHealth) {
		t.Fatalf("unregistered egress accepted: %v", err)
	}
	// A replayed result at the same observation time cannot count twice.
	m = newRegistered(t, scenarioConfig())
	if _, _, err := m.Feed("egress-a", step{at: 0, carrier: true, reachable: true}.result()); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, _, err := m.Feed("egress-a", step{at: 0, carrier: true, reachable: true}.result()); !errors.Is(err, ErrEgressHealth) {
			t.Fatalf("replayed result accepted: %v", err)
		}
	}
	if state, _ := m.State("egress-a"); state.Phase != domain.EgressHealthSuspect {
		t.Fatalf("replayed evidence counted: %s", state.Phase)
	}
}

func TestMachineRegisterAndRemove(t *testing.T) {
	m := New()
	if err := m.Register("", scenarioConfig(), testEpoch); !errors.Is(err, ErrEgressHealth) {
		t.Fatalf("empty id accepted: %v", err)
	}
	if err := m.Register("egress-a", domain.EgressProbeConfig{}, testEpoch); !errors.Is(err, ErrEgressHealth) {
		t.Fatalf("empty config accepted: %v", err)
	}
	if err := m.Register("egress-a", scenarioConfig(), testEpoch); err != nil {
		t.Fatal(err)
	}
	if err := m.Register("egress-a", scenarioConfig(), testEpoch); !errors.Is(err, ErrEgressHealth) {
		t.Fatalf("duplicate registration accepted: %v", err)
	}
	if state, ok := m.State("egress-a"); !ok || state.Phase != domain.EgressHealthSuspect || !state.ChangedAt.Equal(testEpoch) {
		t.Fatalf("registration did not start suspect: %+v", state)
	}
	if !m.Remove("egress-a") || m.Remove("egress-a") || m.Registered("egress-a") {
		t.Fatal("remove did not delete the registration exactly once")
	}
	if _, ok := (*Machine)(nil).State("egress-a"); ok {
		t.Fatal("nil machine reported a state")
	}
}

func TestMachineStatesAreOrderedCopies(t *testing.T) {
	m := New()
	for _, id := range []string{"c", "a", "b"} {
		if err := m.Register(id, scenarioConfig(), testEpoch); err != nil {
			t.Fatal(err)
		}
	}
	states := m.States()
	if len(states) != 3 || states[0].EgressID != "a" || states[1].EgressID != "b" || states[2].EgressID != "c" {
		t.Fatalf("states are not ordered: %+v", states)
	}
	states[0].Phase = domain.EgressHealthHealthy
	if state, _ := m.State("a"); state.Phase != domain.EgressHealthSuspect {
		t.Fatal("States exposed internal state")
	}
}

func runTable(t *testing.T, steps []step) {
	t.Helper()
	feedSteps(t, newRegistered(t, scenarioConfig()), steps)
}

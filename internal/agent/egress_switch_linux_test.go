//go:build linux

package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"switchyard/internal/domain"
)

// fakeDataplane records the selector moves the engine asks for.
type fakeDataplane struct {
	selected []domain.SelectorPosition
	restored []domain.SelectorPosition
	blocks   int
	fail     error
}

func (f *fakeDataplane) Select(_ context.Context, _ string, position domain.SelectorPosition) error {
	if f.fail != nil {
		return f.fail
	}
	f.selected = append(f.selected, position)
	return nil
}

func (f *fakeDataplane) Restore(_ context.Context, _ string, position domain.SelectorPosition) error {
	if f.fail != nil {
		return f.fail
	}
	f.restored = append(f.restored, position)
	return nil
}

func (f *fakeDataplane) Block(context.Context, string) error {
	if f.fail != nil {
		return f.fail
	}
	f.blocks++
	return nil
}

func switchKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
}

var switchPlan = strings.Repeat("a", 64)

func switchProgram() domain.LinuxRoutedProgram {
	return domain.LinuxRoutedProgram{NodeID: "node", NamespaceID: "root",
		Selectors: []domain.LinuxSelectorGroup{{ID: "0123456789abcdef", Family: domain.PathIPv4, Initial: 0,
			Candidates: []domain.LinuxSelectorCandidate{
				{Position: 0, EgressID: "primary", LeaseID: "primary", Interface: "tun0", Mark: 0x01000000, Mask: 0xff000000, Table: 4001},
				{Position: 1, EgressID: "backup", LeaseID: "backup", Interface: "tun1", Mark: 0x02000000, Mask: 0xff000000, Table: 4002},
			}}}}
}

// switchHealth builds valid probe evidence: a down candidate kept its carrier
// but timed out, everything else has carrier and, when healthy, reachability.
func switchHealth(phase0, phase1 domain.EgressHealthPhase, at time.Time) map[string]domain.EgressHealthState {
	state := func(id string, phase domain.EgressHealthPhase) domain.EgressHealthState {
		result := domain.EgressProbeResult{ObservedAt: at, CarrierUp: true, Latency: time.Millisecond}
		switch phase {
		case domain.EgressHealthHealthy:
			result.Reachable = true
		case domain.EgressHealthDown:
			result.Failure = domain.EgressProbeTimedOut
		}
		return domain.EgressHealthState{EgressID: id, Phase: phase, LastResult: result, ChangedAt: at}
	}
	return map[string]domain.EgressHealthState{"primary": state("primary", phase0), "backup": state("backup", phase1)}
}

func newSwitchEngine(t *testing.T, dataplane SelectorDataplane) EgressSwitchEngine {
	t.Helper()
	return EgressSwitchEngine{JournalDirectory: t.TempDir(), TenantID: "tenant", NodeID: "node",
		NamespaceID: "root", Key: switchKey(), Dataplane: dataplane}
}

func TestEgressSwitchEngineSwitchesPersistsAndQueues(t *testing.T) {
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	dataplane := &fakeDataplane{}
	engine := newSwitchEngine(t, dataplane)
	program := switchProgram()
	states, queued, err := engine.Reconcile(t.Context(), switchPlan, program, nil, nil,
		switchHealth(domain.EgressHealthDown, domain.EgressHealthHealthy, at), at)
	if err != nil {
		t.Fatal(err)
	}
	if len(dataplane.selected) != 1 || dataplane.selected[0] != 1 || queued != 1 {
		t.Fatalf("switch not applied or not queued: selected=%v queued=%d", dataplane.selected, queued)
	}
	state := states[program.Selectors[0].ID]
	if state.Position != 1 || !state.ValidFor(switchPlan, 2) {
		t.Fatalf("state was not persisted for the plan: %+v", state)
	}

	// A second round with the same evidence must not move or duplicate.
	_, queued, err = engine.Reconcile(t.Context(), switchPlan, program, nil, nil,
		switchHealth(domain.EgressHealthDown, domain.EgressHealthHealthy, at.Add(time.Second)), at.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if len(dataplane.selected) != 1 || queued != 0 {
		t.Fatalf("steady state repeated the switch: selected=%v queued=%d", dataplane.selected, queued)
	}

	// The queue survives a reload and delivers in order.
	_, pending, err := engine.Load(switchPlan)
	if err != nil || len(pending) != 1 || !pending[0].Observation {
		t.Fatalf("queued observation was not durable: %+v %v", pending, err)
	}
	var delivered []EgressSwitchQueued
	count, err := engine.Deliver(t.Context(), switchPlan, func(_ context.Context, item EgressSwitchQueued) error {
		delivered = append(delivered, item)
		return nil
	})
	if err != nil || count != 1 || len(delivered) != 1 || delivered[0].Sequence != 2 {
		t.Fatalf("delivery: %d %v %+v", count, err, delivered)
	}
	if _, pending, err = engine.Load(switchPlan); err != nil || len(pending) != 0 {
		t.Fatalf("delivered record remained queued: %+v %v", pending, err)
	}
}

func TestEgressSwitchEngineKeepsEvidenceWhenOffline(t *testing.T) {
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	dataplane := &fakeDataplane{}
	engine := newSwitchEngine(t, dataplane)
	if _, _, err := engine.Reconcile(t.Context(), switchPlan, switchProgram(), nil, nil,
		switchHealth(domain.EgressHealthDown, domain.EgressHealthHealthy, at), at); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("control plane offline")
	if _, err := engine.Deliver(t.Context(), switchPlan, func(context.Context, EgressSwitchQueued) error { return failure }); !errors.Is(err, failure) {
		t.Fatalf("offline delivery did not report the failure: %v", err)
	}
	// The record is still queued after a failed attempt, and a new plan round
	// does not drop it.
	if _, pending, err := engine.Load(switchPlan); err != nil || len(pending) != 1 {
		t.Fatalf("evidence was lost while offline: %+v %v", pending, err)
	}
	if _, _, err := engine.Reconcile(t.Context(), switchPlan, switchProgram(), nil, nil,
		switchHealth(domain.EgressHealthDown, domain.EgressHealthHealthy, at.Add(time.Second)), at.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var delivered []EgressSwitchQueued
	if _, err := engine.Deliver(t.Context(), switchPlan, func(_ context.Context, item EgressSwitchQueued) error {
		delivered = append(delivered, item)
		return nil
	}); err != nil || len(delivered) != 1 {
		t.Fatalf("backlog was not replayed after recovery: %+v %v", delivered, err)
	}
}

// TestEgressSwitchEngineRejectsAQueueOverflow fills the durable queue and
// proves one more record is refused instead of silently dropped.
func TestEgressSwitchEngineRejectsAQueueOverflow(t *testing.T) {
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	engine := newSwitchEngine(t, &fakeDataplane{})
	journal, err := openNodeJournalRaw(engine.JournalDirectory)
	if err != nil {
		t.Fatal(err)
	}
	record := egressSwitchJournal{SchemaVersion: egressSwitchJournalSchema, PlanHash: switchPlan}
	for range MaxEgressSwitchQueue {
		record.Queue = append(record.Queue, EgressSwitchQueued{GroupID: "0123456789abcdef", PlanHash: switchPlan,
			Sequence: 1, Observation: true, Raw: []byte(`{}`)})
	}
	if err := journal.writeRecord(egressSwitchJournalFile, maxEgressSwitchJournalBytes, record); err != nil {
		t.Fatal(err)
	}
	journal.close()
	_, _, err = engine.Reconcile(t.Context(), switchPlan, switchProgram(), nil, nil,
		switchHealth(domain.EgressHealthDown, domain.EgressHealthHealthy, at), at)
	if !errors.Is(err, ErrEgressSwitchQueue) {
		t.Fatalf("a full queue accepted more evidence: %v", err)
	}
}

func TestEgressSwitchEngineResetsStateForANewPlan(t *testing.T) {
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	engine := newSwitchEngine(t, &fakeDataplane{})
	if _, _, err := engine.Reconcile(t.Context(), switchPlan, switchProgram(), nil, nil,
		switchHealth(domain.EgressHealthDown, domain.EgressHealthHealthy, at), at); err != nil {
		t.Fatal(err)
	}
	nextPlan := strings.Repeat("b", 64)
	states, _, err := engine.Reconcile(t.Context(), nextPlan, switchProgram(), nil, nil,
		switchHealth(domain.EgressHealthHealthy, domain.EgressHealthHealthy, at.Add(time.Minute)), at.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	state := states[switchProgram().Selectors[0].ID]
	if state.PlanHash != nextPlan || state.Position != 0 {
		t.Fatalf("state survived into a new plan: %+v", state)
	}
}

func TestEgressSwitchEngineHonoursDirectivesAndPins(t *testing.T) {
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	dataplane := &fakeDataplane{}
	engine := newSwitchEngine(t, dataplane)
	group := switchProgram().Selectors[0].ID
	directives := map[string]domain.EgressSwitchDirective{group: {Mode: domain.EgressSwitchFixed, MaxSwitches: 4,
		SwitchWindow: time.Minute, Cooldown: 0}}
	states, queued, err := engine.Reconcile(t.Context(), switchPlan, switchProgram(), directives, nil,
		switchHealth(domain.EgressHealthDown, domain.EgressHealthHealthy, at), at)
	if err != nil {
		t.Fatal(err)
	}
	if len(dataplane.selected) != 0 || states[group].Position != 0 {
		t.Fatalf("fixed mode switched: %+v", dataplane.selected)
	}
	if queued != 1 {
		t.Fatalf("fixed-mode fault did not queue the alert: %d", queued)
	}
	// The alert is an alert, not an observation.
	_, pending, err := engine.Load(switchPlan)
	if err != nil || len(pending) != 1 || pending[0].Observation {
		t.Fatalf("fixed-mode record is not an alert: %+v %v", pending, err)
	}
}

func TestEgressSwitchEngineRefusesInvalidInputs(t *testing.T) {
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name   string
		engine EgressSwitchEngine
		plan   string
	}{
		{"no journal", EgressSwitchEngine{TenantID: "tenant", Key: switchKey(), Dataplane: &fakeDataplane{}}, switchPlan},
		{"no dataplane", EgressSwitchEngine{JournalDirectory: t.TempDir(), TenantID: "tenant", Key: switchKey()}, switchPlan},
		{"no key", EgressSwitchEngine{JournalDirectory: t.TempDir(), TenantID: "tenant", Dataplane: &fakeDataplane{}}, switchPlan},
		{"no plan", newSwitchEngine(t, &fakeDataplane{}), ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, _, err := test.engine.Reconcile(t.Context(), test.plan, switchProgram(), nil, nil, nil, at); err == nil {
				t.Fatal("invalid engine accepted a reconcile")
			}
		})
	}
}

func TestEgressCandidatesTreatUnprovenAsSuspect(t *testing.T) {
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	group := switchProgram().Selectors[0]
	candidates := egressCandidates(group, map[string]domain.EgressHealthState{}, at)
	if len(candidates) != 2 || candidates[0].Phase != domain.EgressHealthSuspect ||
		candidates[1].Phase != domain.EgressHealthSuspect || !candidates[0].ObservedAt.Equal(at) {
		t.Fatalf("unproven candidates were not suspect: %+v", candidates)
	}
	health := switchHealth(domain.EgressHealthHealthy, domain.EgressHealthDown, at)
	candidates = egressCandidates(group, health, at)
	if candidates[0].Phase != domain.EgressHealthHealthy || candidates[1].Phase != domain.EgressHealthDown ||
		candidates[1].Failure != domain.EgressProbeTimedOut {
		t.Fatalf("health evidence was not projected: %+v", candidates)
	}
}

func TestEgressSwitchEngineQueuedEnvelopeVerifies(t *testing.T) {
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	key := switchKey()
	engine := EgressSwitchEngine{JournalDirectory: t.TempDir(), TenantID: "tenant", NodeID: "node", NamespaceID: "root",
		Key: key, Dataplane: &fakeDataplane{}}
	if _, _, err := engine.Reconcile(t.Context(), switchPlan, switchProgram(), nil, nil,
		switchHealth(domain.EgressHealthDown, domain.EgressHealthHealthy, at), at); err != nil {
		t.Fatal(err)
	}
	_, pending, err := engine.Load(switchPlan)
	if err != nil || len(pending) != 1 || !pending[0].Observation {
		t.Fatalf("queued record: %+v %v", pending, err)
	}
	var signed domain.SignedEgressSwitchObservation
	if json.Unmarshal(pending[0].Raw, &signed) != nil {
		t.Fatal("queued record is not the signed observation envelope")
	}
	signer := domain.NodeRecoverySigner{Scope: domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "root"},
		PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	if err := signed.Verify(signer); err != nil {
		t.Fatalf("queued observation does not verify: %v", err)
	}
}

func TestEgressSwitchDriftSeparatesAuthorizedFromForeign(t *testing.T) {
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	engine := newSwitchEngine(t, &fakeDataplane{})
	program := switchProgram()
	group := program.Selectors[0].ID
	if _, _, err := engine.Reconcile(t.Context(), switchPlan, program, nil, nil,
		switchHealth(domain.EgressHealthDown, domain.EgressHealthHealthy, at), at); err != nil {
		t.Fatal(err)
	}
	// The installed element still names the authorized position.
	read := func(context.Context, string) (domain.SelectorPosition, bool, error) { return 1, true, nil }
	conflicts, err := engine.EgressSwitchDrift(t.Context(), switchPlan, program, read)
	if err != nil || len(conflicts) != 0 {
		t.Fatalf("an authorized switch was reported as drift: %+v %v", conflicts, err)
	}
	// A foreign element is reported, and the authorized position is kept.
	read = func(context.Context, string) (domain.SelectorPosition, bool, error) { return 0, true, nil }
	conflicts, err = engine.EgressSwitchDrift(t.Context(), switchPlan, program, read)
	if err != nil || len(conflicts) != 1 || conflicts[0].Conflict.ExpectedPosition != 1 ||
		conflicts[0].Conflict.ObservedPosition != 0 || conflicts[0].Conflict.ObservedBlocked {
		t.Fatalf("foreign element not reported: %+v %v", conflicts, err)
	}
	// The node's own block is not drift.
	blockedProgram := program
	blockedState, _, err := engine.Reconcile(t.Context(), switchPlan, blockedProgram, nil, nil,
		switchHealth(domain.EgressHealthDown, domain.EgressHealthDown, at.Add(time.Minute)), at.Add(time.Minute))
	if err != nil || !blockedState[group].Blocked {
		t.Fatalf("group was not blocked: %+v %v", blockedState, err)
	}
	read = func(context.Context, string) (domain.SelectorPosition, bool, error) { return 0, false, nil }
	if conflicts, err = engine.EgressSwitchDrift(t.Context(), switchPlan, blockedProgram, read); err != nil || len(conflicts) != 0 {
		t.Fatalf("the node's own managed block was reported as drift: %+v %v", conflicts, err)
	}
	// Restoring an element while the node believes it blocked is drift too.
	read = func(context.Context, string) (domain.SelectorPosition, bool, error) { return 0, true, nil }
	if conflicts, err = engine.EgressSwitchDrift(t.Context(), switchPlan, blockedProgram, read); err != nil || len(conflicts) != 1 {
		t.Fatalf("an element restored over a managed block was not reported: %+v %v", conflicts, err)
	}
}

func TestEgressSwitchEngineAppliesAPinnedPosition(t *testing.T) {
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	dataplane := &fakeDataplane{}
	engine := newSwitchEngine(t, dataplane)
	group := switchProgram().Selectors[0].ID
	pins := map[string]domain.EgressSwitchPin{group: {GroupID: group, Position: 1, PlanHash: switchPlan, IssuedAt: at}}
	states, queued, err := engine.Reconcile(t.Context(), switchPlan, switchProgram(), nil, pins,
		switchHealth(domain.EgressHealthHealthy, domain.EgressHealthHealthy, at), at)
	if err != nil {
		t.Fatal(err)
	}
	if len(dataplane.selected) != 1 || dataplane.selected[0] != 1 || queued != 1 ||
		states[group].Pin == nil || states[group].Pin.Position != 1 {
		t.Fatalf("the pin did not reach the selector: %+v queued=%d", dataplane.selected, queued)
	}
	if _, pending, err := engine.Load(switchPlan); err != nil || len(pending) != 1 || !pending[0].Observation {
		t.Fatalf("the pinned switch was not reported: %+v %v", pending, err)
	}
	// Removing the pin returns the group to the published order after the
	// cooldown, and the persisted pin does not resurrect itself.
	states, _, err = engine.Reconcile(t.Context(), switchPlan, switchProgram(), nil, nil,
		switchHealth(domain.EgressHealthHealthy, domain.EgressHealthHealthy, at.Add(2*time.Minute)), at.Add(2*time.Minute))
	if err != nil || states[group].Pin != nil || states[group].Position != 0 || len(dataplane.selected) != 2 {
		t.Fatalf("the cleared pin did not return to the published order: %+v %v", states[group], err)
	}
}

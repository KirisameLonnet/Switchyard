//go:build linux

package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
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
	// failOn names one group whose dataplane calls fail, so a test can prove
	// one group's failure does not discard another group's change.
	failOn string
}

var errFakeDataplane = errors.New("fake dataplane refused")

func (f *fakeDataplane) Select(_ context.Context, group string, position domain.SelectorPosition) error {
	if f.fail != nil || group == f.failOn {
		return errors.Join(f.fail, errFakeDataplane)
	}
	f.selected = append(f.selected, position)
	return nil
}

func (f *fakeDataplane) Restore(_ context.Context, group string, position domain.SelectorPosition) error {
	if f.fail != nil || group == f.failOn {
		return errors.Join(f.fail, errFakeDataplane)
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
	if err != nil || count != 1 || len(delivered) != 1 || delivered[0].Sequence != 1 {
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
		switchHealth(domain.EgressHealthHealthy, domain.EgressHealthHealthy, at.Add(2*time.Minute)), at.Add(5*time.Minute))
	if err != nil || states[group].Pin != nil || states[group].Position != 0 || len(dataplane.selected) != 2 {
		t.Fatalf("the cleared pin did not return to the published order: %+v %v", states[group], err)
	}
}

// A version that installs position 1 must not be reported as a switch on the
// first round, and drift must compare against that initial, not against 0.
func TestEgressSwitchEngineStartsAtThePublishedInitial(t *testing.T) {
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	dataplane := &fakeDataplane{}
	engine := newSwitchEngine(t, dataplane)
	program := switchProgram()
	program.Selectors[0].Initial = 1
	states, queued, err := engine.Reconcile(t.Context(), switchPlan, program, nil, nil,
		switchHealth(domain.EgressHealthDown, domain.EgressHealthHealthy, at), at)
	if err != nil {
		t.Fatal(err)
	}
	if len(dataplane.selected) != 0 || queued != 0 || states[program.Selectors[0].ID].Position != 1 {
		t.Fatalf("the published initial was not adopted: %+v selected=%v queued=%d", states, dataplane.selected, queued)
	}
	// The drift expectation is the initial, so an installed element at 1
	// matches and one at 0 is a conflict.
	read := func(context.Context, string) (domain.SelectorPosition, bool, error) { return 1, true, nil }
	if conflicts, err := engine.EgressSwitchDrift(t.Context(), switchPlan, program, read); err != nil || len(conflicts) != 0 {
		t.Fatalf("the install was reported as drift: %+v %v", conflicts, err)
	}
	read = func(context.Context, string) (domain.SelectorPosition, bool, error) { return 0, true, nil }
	if conflicts, err := engine.EgressSwitchDrift(t.Context(), switchPlan, program, read); err != nil || len(conflicts) != 1 {
		t.Fatalf("a differing element was not reported: %+v %v", conflicts, err)
	}
}

// A record the control plane proves unacceptable must not block later evidence:
// it moves to the local dead letter and delivery continues with the next record.
func TestEgressSwitchDeliverRetiresARejectedRecord(t *testing.T) {
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	engine := newSwitchEngine(t, &fakeDataplane{})
	states, queued, err := engine.Reconcile(t.Context(), switchPlan, switchProgram(), nil, nil,
		switchHealth(domain.EgressHealthDown, domain.EgressHealthHealthy, at), at)
	if err != nil || queued != 1 {
		t.Fatalf("setup: %+v %d %v", states, queued, err)
	}
	first := true
	delivered, err := engine.Deliver(t.Context(), switchPlan, func(context.Context, EgressSwitchQueued) error {
		if first {
			first = false
			return ErrEgressSwitchRejected
		}
		return nil
	})
	if err != nil || delivered != 1 {
		t.Fatalf("a rejected record stopped delivery: %d %v", delivered, err)
	}
	_, pending, err := engine.Load(switchPlan)
	if err != nil || len(pending) != 0 {
		t.Fatalf("the rejected record stayed queued: %+v %v", pending, err)
	}
	// A retryable failure still keeps the record at the head of the queue.
	// The fault clears, which queues the recovering switch.
	// The primary must have been healthy for the full cooldown before the
	// group returns, so the recovery is dated well before the round.
	if _, _, err := engine.Reconcile(t.Context(), switchPlan, switchProgram(), nil, nil,
		switchHealth(domain.EgressHealthHealthy, domain.EgressHealthHealthy, at.Add(2*time.Minute)),
		at.Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Deliver(t.Context(), switchPlan, func(context.Context, EgressSwitchQueued) error {
		return context.DeadlineExceeded
	}); err == nil {
		t.Fatal("a retryable failure did not return")
	}
	if _, pending, err = engine.Load(switchPlan); err != nil || len(pending) != 1 {
		t.Fatalf("a retryable failure dropped the record: %+v %v", pending, err)
	}
}

// D4: the group state is the durable record. A dataplane failure rolls that
// group back, Resume aligns nft to the state that actually holds, and a state
// from another plan is dropped rather than replayed.
func TestEgressSwitchStateIsAuthoritativeAfterAFailedApply(t *testing.T) {
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	dataplane := &fakeDataplane{}
	engine := newSwitchEngine(t, dataplane)
	program := switchProgram()
	group := program.Selectors[0].ID
	dataplane.fail = errors.New("transient nft error")
	if _, _, err := engine.Reconcile(t.Context(), switchPlan, program, nil, nil,
		switchHealth(domain.EgressHealthDown, domain.EgressHealthHealthy, at), at); err != nil {
		t.Fatalf("one failed group ended the round: %v", err)
	}
	// The failed group kept its previous state and recorded the revert.
	states, pending, err := engine.Load(switchPlan)
	if err != nil || states[group].Position != 0 {
		t.Fatalf("the failed group was marked applied: %+v %v", states[group], err)
	}
	if len(pending) != 1 {
		t.Fatalf("expected only the rollback record, got %d", len(pending))
	}
	requireSwitchRollback(t, engine, pending[0], 0, "primary")
	var signed domain.SignedEgressSwitchObservation
	if err := json.Unmarshal(pending[0].Raw, &signed); err != nil ||
		signed.Observation.Evidence.ToPhase != domain.EgressHealthDown ||
		signed.Observation.Evidence.ToFailure != domain.EgressProbeTimedOut {
		t.Fatalf("rollback changed the previously selected candidate's probe evidence: %+v, %v", signed.Observation.Evidence, err)
	}
	// Resume aligns nft to the persisted state, which is the initial position.
	dataplane.fail = nil
	replayed, err := engine.Resume(t.Context(), switchPlan, program)
	if err != nil || replayed != 1 || len(dataplane.selected) != 1 || dataplane.selected[0] != 0 {
		t.Fatalf("Resume did not align the state: %d %+v %v", replayed, dataplane.selected, err)
	}
}

func requireSwitchRollback(t *testing.T, engine EgressSwitchEngine, item EgressSwitchQueued, position domain.SelectorPosition, egress string) {
	t.Helper()
	signer := domain.NodeRecoverySigner{Scope: engine.Scope(), PublicKey: base64.RawURLEncoding.EncodeToString(engine.Key.Public().(ed25519.PublicKey))}
	var signed domain.SignedEgressSwitchObservation
	if !item.Observation || json.Unmarshal(item.Raw, &signed) != nil || signed.Verify(signer) != nil ||
		signed.Observation.Reason != "apply-failed" || signed.Observation.ToPosition != position || signed.Observation.ToEgressID != egress {
		t.Fatalf("expected a signed rollback to %d/%s, got %+v", position, egress, signed.Observation)
	}
}

// D1: a full report queue must not block switching. The queue coalesces to one
// snapshot per group and carries a gap marker.
func TestEgressSwitchFullQueueCoalescesInsteadOfBlocking(t *testing.T) {
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	dataplane := &fakeDataplane{}
	engine := newSwitchEngine(t, dataplane)
	journal, err := openNodeJournal(engine.JournalDirectory)
	if err != nil {
		t.Fatal(err)
	}
	record := egressSwitchJournal{SchemaVersion: egressSwitchJournalSchema, PlanHash: switchPlan}
	for index := range MaxEgressSwitchQueue {
		record.Queue = append(record.Queue, EgressSwitchQueued{GroupID: switchProgram().Selectors[0].ID,
			PlanHash: switchPlan, Sequence: uint64(index + 1), Observation: true, Raw: []byte(`{}`)})
	}
	if err := journal.writeRecord(egressSwitchJournalFile, maxEgressSwitchJournalBytes, record); err != nil {
		t.Fatal(err)
	}
	journal.close()
	_, queued, err := engine.Reconcile(t.Context(), switchPlan, switchProgram(), nil, nil,
		switchHealth(domain.EgressHealthDown, domain.EgressHealthHealthy, at), at)
	if err != nil || queued != 1 || len(dataplane.selected) != 1 || dataplane.selected[0] != 1 {
		t.Fatalf("a full queue blocked the switch: %d %+v %v", queued, dataplane.selected, err)
	}
	_, pending, err := engine.Load(switchPlan)
	if err != nil || len(pending) != 1 {
		t.Fatalf("the queue was not coalesced to one snapshot: %d %v", len(pending), err)
	}
}

// One failing group must not discard another group's applied change or its
// queued observation.
func TestEgressSwitchKeepsAlreadyAppliedGroups(t *testing.T) {
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	dataplane := &fakeDataplane{}
	engine := newSwitchEngine(t, dataplane)
	program := switchProgram()
	second := program.Selectors[0]
	second.ID = "fedcba9876543210"
	program.Selectors = append(program.Selectors, second)
	dataplane.failOn = second.ID
	if _, _, err := engine.Reconcile(t.Context(), switchPlan, program, nil, nil,
		switchHealth(domain.EgressHealthDown, domain.EgressHealthHealthy, at), at); err != nil {
		t.Fatalf("one failing group ended the round: %v", err)
	}
	states, pending, err := engine.Load(switchPlan)
	if err != nil {
		t.Fatal(err)
	}
	if states[program.Selectors[0].ID].Position != 1 {
		t.Fatalf("the applied group lost its change: %+v", states[program.Selectors[0].ID])
	}
	if states[second.ID].Position != 0 {
		t.Fatalf("the failed group was marked applied: %+v", states[second.ID])
	}
	// The applied group reports a switch; the failed group reports its
	// rollback instead.
	applied, rolledBack := 0, 0
	for _, item := range pending {
		if item.GroupID == program.Selectors[0].ID {
			applied++
		}
		if item.GroupID == second.ID {
			requireSwitchRollback(t, engine, item, 0, "primary")
			rolledBack++
		}
	}
	if applied != 1 || rolledBack != 1 {
		t.Fatalf("the groups' records were lost: %+v", pending)
	}
}

// A group with one candidate has nothing to choose, so it is skipped instead of
// failing the whole node, and a stale pin is refused with one alert.
func TestEgressSwitchEngineSkipsUnopposableGroupsAndStalePins(t *testing.T) {
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	dataplane := &fakeDataplane{}
	engine := newSwitchEngine(t, dataplane)
	program := switchProgram()
	single := program.Selectors[0]
	single.ID, single.Candidates = "fedcba9876543210", single.Candidates[:1]
	program.Selectors = append([]domain.LinuxSelectorGroup{single}, program.Selectors...)
	group := program.Selectors[1].ID
	pins := map[string]domain.EgressSwitchPin{group: {GroupID: group, Position: 3,
		PlanHash: switchPlan, IssuedAt: at}}
	states, queued, err := engine.Reconcile(t.Context(), switchPlan, program, nil, pins,
		switchHealth(domain.EgressHealthDown, domain.EgressHealthHealthy, at), at)
	if err != nil {
		t.Fatalf("a single-candidate group or a stale pin stopped the node: %v", err)
	}
	// The switchable group still moved and reported; the stale pin did not
	// stop it and produced one alert instead.
	if states[group].Position != 1 || len(dataplane.selected) != 1 || queued != 2 {
		t.Fatalf("the switchable group did not run: %+v selected=%v queued=%d", states[group], dataplane.selected, queued)
	}
	// The single-candidate group is not invented into the journal.
	if _, ok := states[single.ID]; ok {
		t.Fatalf("an unopposable group was orchestrated: %+v", states[single.ID])
	}
}

// Delivery must not hold the journal lock across the RPC: an offline control
// plane would otherwise block the decision loop from persisting a switch.
func TestEgressSwitchDeliverDoesNotHoldTheJournalAcrossTheCall(t *testing.T) {
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	engine := newSwitchEngine(t, &fakeDataplane{})
	if _, _, err := engine.Reconcile(t.Context(), switchPlan, switchProgram(), nil, nil,
		switchHealth(domain.EgressHealthDown, domain.EgressHealthHealthy, at), at); err != nil {
		t.Fatal(err)
	}
	var reentered bool
	if _, err := engine.Deliver(t.Context(), switchPlan, func(context.Context, EgressSwitchQueued) error {
		// A second writer must be able to take the lock while the RPC is in
		// flight, which is exactly what the decision loop needs.
		journal, err := openNodeJournal(engine.JournalDirectory)
		if err != nil {
			return err
		}
		defer journal.close()
		reentered = true
		return nil
	}); err != nil || !reentered {
		t.Fatalf("the journal stayed locked across the delivery: %v", err)
	}
}

// An operator directive is an authorized node command: it must verify, persist,
// survive a restart, and expire with its plan. A stale pin from the config is
// only an offline fallback.
func TestEgressSwitchDirectivePersistsAndExpiresWithThePlan(t *testing.T) {
	// Directives are wall-clock bounded, so the fixture sits in the present.
	now := time.Now().UTC().Truncate(time.Second)
	engine := newSwitchEngine(t, &fakeDataplane{})
	groups := map[string]bool{switchProgram().Selectors[0].ID: true}
	group := switchProgram().Selectors[0].ID
	signer := domain.NodeRecoverySigner{Scope: domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "root"},
		PublicKey: base64.RawURLEncoding.EncodeToString(engine.Key.Public().(ed25519.PublicKey))}
	version := uint64(0)
	signed := func(plan string, pin *domain.EgressSwitchPin, clear bool, expires time.Time) domain.SignedEgressSwitchGroupDirective {
		t.Helper()
		version++
		directive, err := domain.SignEgressSwitchGroupDirective(domain.EgressSwitchGroupDirective{
			SchemaVersion: domain.EgressSwitchDirectiveVersion, TenantID: "tenant", NodeID: "node", NamespaceID: "root",
			PlanHash: plan, GroupID: group, Directive: domain.DefaultEgressSwitchDirective(), Pin: pin, Clear: clear,
			OperationID: "op-1", Version: version, IssuedAt: expires.Add(-time.Minute).Format(time.RFC3339),
			ExpiresAt: expires.Format(time.RFC3339)}, engine.Key)
		if err != nil {
			t.Fatal(err)
		}
		return directive
	}
	pin := &domain.EgressSwitchPin{GroupID: group, Position: 1, PlanHash: switchPlan, IssuedAt: now}
	// A valid signed pin is persisted for this plan.
	if _, err := engine.ApplyEgressSwitchDirective(t.Context(), switchPlan, signed(switchPlan, pin, false, now.Add(time.Minute)),
		signer, now, groups); err != nil {
		t.Fatalf("a valid directive was refused: %v", err)
	}
	directives, err := engine.LoadEgressSwitchDirectives(switchPlan)
	if err != nil || directives[group].Pin == nil || directives[group].Pin.Position != 1 {
		t.Fatalf("the directive was not persisted: %+v %v", directives, err)
	}
	// A new plan does not inherit it.
	if next, err := engine.LoadEgressSwitchDirectives(strings.Repeat("b", 64)); err != nil || len(next) != 0 {
		t.Fatalf("a new plan inherited a stale directive: %+v %v", next, err)
	}
	// A directive for another plan, an expired one, or another group's command
	// is refused without disturbing the persisted set.
	if _, err := engine.ApplyEgressSwitchDirective(t.Context(), switchPlan,
		signed(strings.Repeat("b", 64), nil, true, now.Add(time.Minute)), signer, now, groups); err == nil {
		t.Fatal("a directive for another plan was accepted")
	}
	if _, err := engine.ApplyEgressSwitchDirective(t.Context(), switchPlan,
		signed(switchPlan, pin, false, now.Add(-time.Minute)), signer, now, groups); err == nil {
		t.Fatal("an expired directive was accepted")
	}
	// A directive signed by another key is refused.
	foreign := domain.SignedEgressSwitchGroupDirective{}
	{
		other, err := domain.SignEgressSwitchGroupDirective(domain.EgressSwitchGroupDirective{
			SchemaVersion: domain.EgressSwitchDirectiveVersion, TenantID: "tenant", NodeID: "node", NamespaceID: "root",
			PlanHash: switchPlan, GroupID: group, Directive: domain.DefaultEgressSwitchDirective(), Pin: pin,
			OperationID: "op-1", Version: 1, IssuedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(time.Minute).Format(time.RFC3339)},
			ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize)))
		if err != nil {
			t.Fatal(err)
		}
		foreign = other
	}
	if directives, err := engine.ApplyEgressSwitchDirective(t.Context(), switchPlan, foreign, signer, now, groups); err == nil {
		t.Fatalf("a directive signed by another key was accepted: %+v", directives)
	}
	// Revocation is a directive too, and it needs no restart.
	if _, err := engine.ApplyEgressSwitchDirective(t.Context(), switchPlan, signed(switchPlan, nil, true, now.Add(time.Minute)),
		signer, now, groups); err != nil {
		t.Fatalf("a revocation was refused: %v", err)
	}
	if directives, err = engine.LoadEgressSwitchDirectives(switchPlan); err != nil || directives[group].Pin != nil ||
		!directives[group].Clear {
		t.Fatalf("the revocation was not persisted: %+v %v", directives, err)
	}
}

// D7: the directive trust root is the control plane's key, never the node's.
// A directive signed by this node must be refused, as must a replayed older
// version; an expired directive is a release.
func TestEgressSwitchDirectiveUsesTheAuthorityKeyAndVersion(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	engine := newSwitchEngine(t, &fakeDataplane{})
	group := switchProgram().Selectors[0].ID
	groups := map[string]bool{group: true}
	authorityKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	authority := domain.NodeRecoverySigner{Scope: engine.Scope(), PublicKey: base64.RawURLEncoding.EncodeToString(authorityKey.Public().(ed25519.PublicKey))}
	pin := &domain.EgressSwitchPin{GroupID: group, Position: 1, PlanHash: switchPlan, IssuedAt: now}
	build := func(key ed25519.PrivateKey, version uint64, expires time.Time) domain.SignedEgressSwitchGroupDirective {
		t.Helper()
		signed, err := domain.SignEgressSwitchGroupDirective(domain.EgressSwitchGroupDirective{
			SchemaVersion: domain.EgressSwitchDirectiveVersion, TenantID: "tenant", NodeID: "node", NamespaceID: "root",
			PlanHash: switchPlan, GroupID: group, Directive: domain.DefaultEgressSwitchDirective(), Pin: pin,
			OperationID: "op", Version: version, IssuedAt: now.Format(time.RFC3339), ExpiresAt: expires.Format(time.RFC3339)}, key)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	// A directive signed by the node's own key is not an authorized command.
	if _, err := engine.ApplyEgressSwitchDirective(t.Context(), switchPlan,
		build(engine.Key, 1, now.Add(time.Minute)), authority, now, groups); !errors.Is(err, domain.ErrEgressSwitchDirective) {
		t.Fatalf("a node-signed directive was accepted: %v", err)
	}
	// The authority key is accepted.
	if _, err := engine.ApplyEgressSwitchDirective(t.Context(), switchPlan,
		build(authorityKey, 5, now.Add(time.Minute)), authority, now, groups); err != nil {
		t.Fatalf("an authority-signed directive was refused: %v", err)
	}
	// A replayed older version is refused, and an equal one is a no-op.
	if _, err := engine.ApplyEgressSwitchDirective(t.Context(), switchPlan,
		build(authorityKey, 4, now.Add(time.Minute)), authority, now, groups); !errors.Is(err, domain.ErrEgressSwitchDirective) {
		t.Fatalf("an older directive version was accepted: %v", err)
	}
	if directives, err := engine.ApplyEgressSwitchDirective(t.Context(), switchPlan,
		build(authorityKey, 5, now.Add(time.Minute)), authority, now, groups); err != nil || directives[group].Version != 5 {
		t.Fatalf("a replayed version was not idempotent: %+v %v", directives, err)
	}
	// The persisted record keeps the newest version.
	if directives, err := engine.LoadEgressSwitchDirectives(switchPlan); err != nil || directives[group].Version != 5 {
		t.Fatalf("the newest version was lost: %+v %v", directives, err)
	}
}

// D7: an expired directive is a release, not a permanent pin. The group falls
// back to its site default without a new command.
func TestEgressSwitchExpiredDirectiveReleasesThePin(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	engine := newSwitchEngine(t, &fakeDataplane{})
	group := switchProgram().Selectors[0].ID
	pin := &domain.EgressSwitchPin{GroupID: group, Position: 1, PlanHash: switchPlan, IssuedAt: now}
	signed, err := domain.SignEgressSwitchGroupDirective(domain.EgressSwitchGroupDirective{
		SchemaVersion: domain.EgressSwitchDirectiveVersion, TenantID: "tenant", NodeID: "node", NamespaceID: "root",
		PlanHash: switchPlan, GroupID: group, Directive: domain.DefaultEgressSwitchDirective(), Pin: pin,
		OperationID: "op", Version: 1, IssuedAt: now.Add(-time.Minute).Format(time.RFC3339),
		ExpiresAt: now.Add(-time.Second).Format(time.RFC3339)}, engine.Key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.ApplyEgressSwitchDirective(t.Context(), switchPlan, signed,
		domain.NodeRecoverySigner{Scope: engine.Scope(), PublicKey: base64.RawURLEncoding.EncodeToString(engine.Key.Public().(ed25519.PublicKey))},
		now.Add(2*time.Minute), map[string]bool{group: true}); err == nil {
		t.Fatal("an expired directive was applied as a live command")
	}
}

// D1: 300 offline rounds must keep switching locally and keep the queue
// bounded by coalescing, never by blocking the dataplane.
func TestEgressSwitchKeepsSwitchingWhileOfflineFor300Rounds(t *testing.T) {
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	dataplane := &fakeDataplane{}
	engine := newSwitchEngine(t, dataplane)
	program := switchProgram()
	group := program.Selectors[0].ID
	at = at.Add(time.Hour) // past the cooldown, so every fault switches
	switches := 0
	for round := range 300 {
		now := at.Add(time.Duration(round) * 3 * time.Minute)
		// Alternate the fault so every round wants to move.
		phases := []domain.EgressHealthPhase{domain.EgressHealthDown, domain.EgressHealthHealthy}
		if round%2 == 1 {
			phases[0], phases[1] = phases[1], phases[0]
		}
		before := len(dataplane.selected)
		if _, _, err := engine.Reconcile(t.Context(), switchPlan, program, nil, nil,
			switchHealth(phases[0], phases[1], now.Add(-2*time.Minute)), now); err != nil {
			t.Fatalf("round %d failed: %v", round, err)
		}
		if len(dataplane.selected) > before {
			switches++
		}
	}
	if switches == 0 {
		t.Fatal("no local switch happened while offline")
	}
	_, pending, err := engine.Load(switchPlan)
	if err != nil || len(pending) > MaxEgressSwitchQueue {
		t.Fatalf("the queue grew unbounded: %d %v", len(pending), err)
	}
	// A coalesced snapshot carries the gap marker, so the control plane sees
	// that older records were dropped: continuity is never inferred.
	gap := false
	signer := domain.NodeRecoverySigner{Scope: engine.Scope(), PublicKey: base64.RawURLEncoding.EncodeToString(engine.Key.Public().(ed25519.PublicKey))}
	for _, item := range pending {
		if item.Observation {
			var signed domain.SignedEgressSwitchObservation
			if err := json.Unmarshal(item.Raw, &signed); err != nil || signed.Verify(signer) != nil {
				t.Fatalf("observation %d does not verify", item.Sequence)
			}
			gap = gap || signed.Observation.Gap
		} else {
			var signed domain.SignedEgressSwitchAlert
			if err := json.Unmarshal(item.Raw, &signed); err != nil || signed.Verify(signer) != nil {
				t.Fatalf("alert %d does not verify", item.Sequence)
			}
		}
	}
	if !gap {
		t.Fatal("no coalesced snapshot carries the gap marker")
	}
	_ = group
}

// D6: one group whose dataplane keeps failing must not delay another group's
// switch. Both groups decide in the same round; the healthy one still moves.
func TestEgressSwitchOneFailedGroupDoesNotDelayAnother(t *testing.T) {
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	dataplane := &fakeDataplane{}
	engine := newSwitchEngine(t, dataplane)
	program := switchProgram()
	second := program.Selectors[0]
	second.ID = "fedcba9876543210"
	program.Selectors = []domain.LinuxSelectorGroup{program.Selectors[0], second}
	dataplane.failOn = program.Selectors[0].ID
	states, queued, err := engine.Reconcile(t.Context(), switchPlan, program, nil, nil,
		switchHealth(domain.EgressHealthDown, domain.EgressHealthHealthy, at), at)
	if err != nil {
		t.Fatalf("one failing group ended the round: %v", err)
	}
	if states[program.Selectors[0].ID].Position != 0 {
		t.Fatalf("the failed group was marked applied: %+v", states[program.Selectors[0].ID])
	}
	// The healthy group switched and reported one observation; the failed
	// group's rollback is queued too but is not a switch.
	if states[second.ID].Position != 1 || queued != 1 {
		t.Fatalf("the healthy group did not switch: %+v queued=%d", states[second.ID], queued)
	}
	_, pending, err := engine.Load(switchPlan)
	if err != nil || len(pending) != 2 {
		t.Fatalf("the round's records were lost: %+v %v", pending, err)
	}
	requireSwitchRollback(t, engine, pending[0], 0, "primary")
}

// N6: a restart against a new plan must not crash or replay stale state. The
// old plan's positions are dropped and the group restarts at the new initial.
func TestEgressSwitchResumeAfterAPlanChange(t *testing.T) {
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	dataplane := &fakeDataplane{}
	engine := newSwitchEngine(t, dataplane)
	program := switchProgram()
	group := program.Selectors[0].ID
	if _, _, err := engine.Reconcile(t.Context(), switchPlan, program, nil, nil,
		switchHealth(domain.EgressHealthDown, domain.EgressHealthHealthy, at), at); err != nil {
		t.Fatal(err)
	}
	// A new release: the group's initial is 1 and it no longer faults.
	next := strings.Repeat("b", 64)
	program.Selectors[0].Initial = 1
	dataplane.selected = nil
	applied, err := engine.Resume(t.Context(), next, program)
	if err != nil || applied != 0 || len(dataplane.selected) != 0 {
		t.Fatalf("a new plan replayed the old state: %d %+v %v", applied, dataplane.selected, err)
	}
	// The first round of the new plan adopts its own initial.
	states, _, err := engine.Reconcile(t.Context(), next, program, nil, nil,
		switchHealth(domain.EgressHealthHealthy, domain.EgressHealthHealthy, at), at)
	if err != nil || states[group].Position != 1 {
		t.Fatalf("the new plan did not start at its initial: %+v %v", states[group], err)
	}
}

func TestEgressSwitchRollbackQueueRemainsBounded(t *testing.T) {
	engine := newSwitchEngine(t, &fakeDataplane{fail: errFakeDataplane})
	program := switchProgram()
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	for i := range MaxEgressSwitchQueue + 1 {
		now := at.Add(time.Duration(i) * time.Second)
		_, _, err := engine.Reconcile(t.Context(), switchPlan, program, nil, nil,
			switchHealth(domain.EgressHealthDown, domain.EgressHealthHealthy, now), now)
		if err != nil {
			t.Fatalf("round %d: %v", i, err)
		}
	}
	_, queue, err := engine.Load(switchPlan)
	if err != nil || len(queue) == 0 || len(queue) > MaxEgressSwitchQueue {
		t.Fatalf("rollback queue length %d: %v", len(queue), err)
	}
	requireSwitchRollback(t, engine, queue[len(queue)-1], 0, "primary")
}

func TestEgressSwitchQuietRoundsLeaveJournalUntouched(t *testing.T) {
	engine := newSwitchEngine(t, &fakeDataplane{})
	program := switchProgram()
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	health := switchHealth(domain.EgressHealthHealthy, domain.EgressHealthHealthy, at)
	if _, _, err := engine.Reconcile(t.Context(), switchPlan, program, nil, nil, health, at); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(engine.JournalDirectory, egressSwitchJournalFile)
	if err := os.Chtimes(path, at, at); err != nil {
		t.Fatal(err)
	}
	for i := range 8 {
		_, n, err := engine.Reconcile(t.Context(), switchPlan, program, nil, nil, health, at.Add(time.Duration(i+1)*time.Second))
		if err != nil || n != 0 {
			t.Fatalf("quiet round %d: queued=%d, error=%v", i, n, err)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(at) {
		t.Fatalf("quiet rounds rewrote the journal: mtime=%s", info.ModTime())
	}
}

func TestEgressSwitchRollbackWriteFailurePreservesSnapshotAndSequence(t *testing.T) {
	dataplane := &fakeDataplane{}
	engine := newSwitchEngine(t, dataplane)
	program := switchProgram()
	group := program.Selectors[0].ID
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	down := switchHealth(domain.EgressHealthDown, domain.EgressHealthHealthy, at)
	if _, _, err := engine.Reconcile(t.Context(), switchPlan, program, nil, nil, down, at); err != nil {
		t.Fatal(err)
	}
	var seen uint64
	if _, err := engine.Deliver(t.Context(), switchPlan, func(_ context.Context, item EgressSwitchQueued) error {
		seen = item.Sequence
		return nil
	}); err != nil || seen == 0 {
		t.Fatalf("deliver initial observation: sequence=%d error=%v", seen, err)
	}
	writeFailed := errors.New("injected rollback write failure")
	failedSequence := uint64(0)
	engine.writeJournal = func(j *nodeJournal, record egressSwitchJournal) error {
		if len(record.Queue) != 0 {
			last := record.Queue[len(record.Queue)-1]
			var signed domain.SignedEgressSwitchObservation
			if json.Unmarshal(last.Raw, &signed) == nil && signed.Observation.Reason == "apply-failed" {
				failedSequence = last.Sequence
				return writeFailed
			}
		}
		return j.writeRecord(egressSwitchJournalFile, maxEgressSwitchJournalBytes, record)
	}
	dataplane.fail = errFakeDataplane
	now := at.Add(3 * time.Minute)
	up := switchHealth(domain.EgressHealthHealthy, domain.EgressHealthDown, now)
	if _, _, err := engine.Reconcile(t.Context(), switchPlan, program, nil, nil, up, now); !errors.Is(err, writeFailed) {
		t.Fatalf("rollback write fault was hidden: %v", err)
	}
	states, pending, err := engine.Load(switchPlan)
	if err != nil || states[group].Position != 1 || len(pending) != 0 || failedSequence <= seen {
		t.Fatalf("rollback lost the prior snapshot: state=%+v pending=%d failed=%d seen=%d err=%v",
			states[group], len(pending), failedSequence, seen, err)
	}
	engine.writeJournal = nil
	dataplane.fail = nil
	if _, _, err := engine.Reconcile(t.Context(), switchPlan, program, nil, nil, up, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	_, pending, err = engine.Load(switchPlan)
	if err != nil || len(pending) != 1 || pending[0].Sequence < failedSequence || pending[0].Sequence <= seen {
		t.Fatalf("sequence did not advance after failed rollback write: seen=%d failed=%d queue=%+v err=%v", seen, failedSequence, pending, err)
	}
}

func TestEgressSwitchRepairsOnlyCorruptGroup(t *testing.T) {
	dataplane := &fakeDataplane{}
	engine := newSwitchEngine(t, dataplane)
	program := switchProgram()
	first := program.Selectors[0]
	second := first
	second.ID = "fedcba9876543210"
	program.Selectors = append(program.Selectors, second)
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	raw, err := json.Marshal(egressSwitchJournal{
		SchemaVersion: egressSwitchJournalSchema, PlanHash: switchPlan,
		States: []egressSwitchStateRecord{{EgressSwitchState: domain.EgressSwitchState{
			GroupID: first.ID, PlanHash: switchPlan, Position: 99, Since: at, Sequence: 13,
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte(`"position":99`), []byte(`"position":"corrupt"`), 1)
	if err := os.WriteFile(filepath.Join(engine.JournalDirectory, egressSwitchJournalFile), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Resume(t.Context(), switchPlan, program); err != nil {
		t.Fatal(err)
	}
	var resets []string
	engine.GroupResult = func(group string, _ time.Time, err error) {
		if errors.Is(err, ErrEgressSwitchStateReset) {
			resets = append(resets, group)
		} else if err != nil {
			t.Errorf("group %s did not recover: %v", group, err)
		}
	}
	for i := range 2 {
		now := at.Add(time.Duration(i) * time.Second)
		states, _, err := engine.Reconcile(t.Context(), switchPlan, program, nil, nil,
			switchHealth(domain.EgressHealthDown, domain.EgressHealthHealthy, now), now)
		if err != nil || states[first.ID].Position != domain.SelectorPosition(i) || states[second.ID].Position != 1 {
			t.Fatalf("round %d: states=%+v, err=%v", i, states, err)
		}
	}
	if len(resets) != 1 || resets[0] != first.ID {
		t.Fatalf("wanted one reset alert for the corrupt group, got %v", resets)
	}
	_, queue, err := engine.Load(switchPlan)
	if err != nil {
		t.Fatal(err)
	}
	signer := domain.NodeRecoverySigner{Scope: engine.Scope(), PublicKey: base64.RawURLEncoding.EncodeToString(engine.Key.Public().(ed25519.PublicKey))}
	signedResets := 0
	for _, item := range queue {
		if item.Observation {
			continue
		}
		var signed domain.SignedEgressSwitchAlert
		if err := json.Unmarshal(item.Raw, &signed); err != nil || signed.Verify(signer) != nil ||
			signed.Alert.Kind != domain.EgressSwitchStateReset || signed.Alert.GroupID != first.ID ||
			signed.Alert.Position != first.Initial || item.Sequence <= 13 {
			t.Fatalf("invalid signed reset alert: %+v %v", signed.Alert, err)
		}
		signedResets++
	}
	if signedResets != 1 {
		t.Fatalf("expected one durable, signed reset alert; got %d", signedResets)
	}
}

func TestEgressSwitchRejectsSignedDirectiveForAnotherScope(t *testing.T) {
	engine := newSwitchEngine(t, &fakeDataplane{})
	group := switchProgram().Selectors[0].ID
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	signer := domain.NodeRecoverySigner{Scope: engine.Scope(), PublicKey: base64.RawURLEncoding.EncodeToString(engine.Key.Public().(ed25519.PublicKey))}
	for _, scope := range []domain.NodeRecoveryScope{
		{TenantID: "other-tenant", NodeID: engine.NodeID, NamespaceID: engine.NamespaceID},
		{TenantID: engine.TenantID, NodeID: "other-node", NamespaceID: engine.NamespaceID},
		{TenantID: engine.TenantID, NodeID: engine.NodeID, NamespaceID: "other-namespace"},
	} {
		signed, err := domain.SignEgressSwitchGroupDirective(domain.EgressSwitchGroupDirective{
			SchemaVersion: domain.EgressSwitchDirectiveVersion, TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID,
			GroupID: group, PlanHash: switchPlan, Version: 1, OperationID: "pin", Directive: domain.DefaultEgressSwitchDirective(),
			IssuedAt: now.Format(time.RFC3339Nano), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339Nano)}, engine.Key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := engine.ApplyEgressSwitchDirective(t.Context(), switchPlan, signed, signer, now, map[string]bool{group: true}); !errors.Is(err, ErrEgressSwitchDirective) {
			t.Fatalf("directive for %+v was not rejected: %v", scope, err)
		}
	}
	loaded, err := engine.LoadEgressSwitchDirectives(switchPlan)
	if err != nil || len(loaded) != 0 {
		t.Fatalf("foreign directive was persisted: %+v, %v", loaded, err)
	}
}

type readableSwitchDataplane struct {
	position domain.SelectorPosition
	present  bool
	fail     error
}

func (d *readableSwitchDataplane) Read(context.Context, string) (domain.SelectorPosition, bool, error) {
	return d.position, d.present, nil
}

func (d *readableSwitchDataplane) Select(_ context.Context, _ string, position domain.SelectorPosition) error {
	if !d.present {
		return errors.New("replace requires an element")
	}
	d.position = position
	return nil
}

func (d *readableSwitchDataplane) Restore(_ context.Context, _ string, position domain.SelectorPosition) error {
	if d.fail != nil {
		return d.fail
	}
	d.position, d.present = position, true
	return nil
}

func (d *readableSwitchDataplane) Block(context.Context, string) error {
	d.present = false
	return nil
}

func TestEgressSwitchRestoresEmptySelectorOnResumeAndReconcile(t *testing.T) {
	dataplane := &readableSwitchDataplane{present: true}
	engine := newSwitchEngine(t, dataplane)
	program := switchProgram()
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	health := switchHealth(domain.EgressHealthDown, domain.EgressHealthHealthy, at)
	if _, _, err := engine.Reconcile(t.Context(), switchPlan, program, nil, nil, health, at); err != nil || dataplane.position != 1 {
		t.Fatalf("set up journal position 1: native=%d, err=%v", dataplane.position, err)
	}
	var conflicts []domain.SignedEgressSwitchConflict
	engine.Conflict = func(c domain.SignedEgressSwitchConflict) { conflicts = append(conflicts, c) }
	dataplane.present = false
	if n, err := engine.Resume(t.Context(), switchPlan, program); err != nil || n != 1 || !dataplane.present || dataplane.position != 1 {
		t.Fatalf("resume did not restore position 1: n=%d present=%v position=%d err=%v", n, dataplane.present, dataplane.position, err)
	}
	dataplane.present, dataplane.position = true, 0
	if _, _, err := engine.Reconcile(t.Context(), switchPlan, program, nil, nil, health, at.Add(time.Second)); err != nil || dataplane.position != 1 {
		t.Fatalf("reconcile did not repair foreign position: native=%d, err=%v", dataplane.position, err)
	}
	dataplane.present, dataplane.fail = false, errors.New("injected restore failure")
	if _, _, err := engine.Reconcile(t.Context(), switchPlan, program, nil, nil, health, at.Add(2*time.Second)); !errors.Is(err, dataplane.fail) {
		t.Fatalf("reconcile silently lost the restore failure: %v", err)
	}
	signer := domain.NodeRecoverySigner{Scope: engine.Scope(), PublicKey: base64.RawURLEncoding.EncodeToString(engine.Key.Public().(ed25519.PublicKey))}
	if len(conflicts) != 3 || !conflicts[0].Conflict.ObservedBlocked || conflicts[1].Conflict.ObservedBlocked || conflicts[1].Conflict.ObservedPosition != 0 {
		t.Fatalf("native mismatches were not reported: %+v", conflicts)
	}
	for _, c := range conflicts {
		if c.Conflict.ExpectedPosition != 1 || c.Verify(signer) != nil {
			t.Fatalf("invalid signed report for native mismatch: %+v", c.Conflict)
		}
	}
}

func TestEgressSwitchOtherGroupsAlertsCannotEvictLatestObservation(t *testing.T) {
	engine := newSwitchEngine(t, &fakeDataplane{})
	program := switchProgram()
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	if _, _, err := engine.Reconcile(t.Context(), switchPlan, program, nil, nil,
		switchHealth(domain.EgressHealthDown, domain.EgressHealthHealthy, at), at); err != nil {
		t.Fatal(err)
	}
	_, pending, err := engine.Load(switchPlan)
	if err != nil || len(pending) != 1 {
		t.Fatalf("set up one observation: %d, %v", len(pending), err)
	}
	want := pending[0]
	record := egressSwitchJournal{Queue: pending}
	alert := domain.EgressSwitchAlert{SchemaVersion: domain.EgressSwitchAlertVersion,
		TenantID: engine.TenantID, NodeID: engine.NodeID, NamespaceID: engine.NamespaceID,
		GroupID: "fedcba9876543210", PlanHash: switchPlan,
		Kind: domain.EgressSwitchFixedFault, Reason: "fault", EgressID: "other", ObservedAt: at.Format(time.RFC3339Nano),
		Evidence: domain.EgressSwitchEvidence{FromPhase: domain.EgressHealthDown, ToPhase: domain.EgressHealthDown,
			FromObservedAt: at, ToObservedAt: at},
	}
	for i := range MaxEgressSwitchQueue + 5 {
		alert.Sequence = uint64(i + 1)
		signed, err := domain.SignEgressSwitchAlert(alert, engine.Key)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		if err := engine.enqueue(&record, []EgressSwitchQueued{{GroupID: alert.GroupID, PlanHash: switchPlan,
			Sequence: alert.Sequence, Raw: raw}}); err != nil {
			t.Fatal(err)
		}
	}
	if len(record.Queue) != MaxEgressSwitchQueue || !sameEgressSwitchQueued(record.Queue[0], want) {
		t.Fatalf("other groups' alerts displaced the most recent observation for %s", want.GroupID)
	}
}

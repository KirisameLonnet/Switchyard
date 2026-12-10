//go:build linux

package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/egressswitch"
	"switchyard/internal/platform/linuxnft"
)

// MaxEgressSwitchQueue bounds the durable local report queue. When it is full
// the newest snapshot for each group is kept and older ones are dropped with a
// gap marker, so a slow control plane never blocks switching.
const MaxEgressSwitchQueue = 256

// MaxEgressSwitchDeadLetter bounds the retired records kept for inspection.
const MaxEgressSwitchDeadLetter = 128

const egressSwitchJournalFile = "egress-switch.json"
const maxEgressSwitchJournalBytes = 1 << 20
const egressSwitchJournalSchema = "switchyard.node-egress-switch.v1"

var (
	ErrEgressSwitchState = errors.New("node egress switch state requires reconciliation")
	// ErrEgressSwitchRejected reports a record the control plane refused as
	// unacceptable (a failed precondition). It is not retried; the node moves
	// it to the local dead letter so later evidence still flows.
	ErrEgressSwitchRejected = errors.New("egress switch record rejected by the control plane")
	// ErrEgressSwitchDirective reports an operator command that is unsigned,
	// expired, or for another plan or group.
	ErrEgressSwitchDirective = domain.ErrEgressSwitchDirective
	ErrEgressSwitchQueue     = errors.New("node egress switch report queue is full")
)

// EgressSwitchQueued is one signed observation or alert waiting for the control
// plane. Records are delivered in sequence order; a delivery failure keeps the
// queue intact so a later attempt replays it.
type EgressSwitchQueued struct {
	GroupID     string          `json:"groupId"`
	PlanHash    string          `json:"planHash"`
	Sequence    uint64          `json:"sequence"`
	Observation bool            `json:"observation"`
	Raw         json.RawMessage `json:"signed"`
}

type egressSwitchJournal struct {
	SchemaVersion string                     `json:"schemaVersion"`
	PlanHash      string                     `json:"planHash"`
	States        []domain.EgressSwitchState `json:"states"`
	Queue         []EgressSwitchQueued       `json:"queue"`
	// DeadLetter holds records the control plane refused as unacceptable. They
	// are kept for inspection and never retried, so one rejected record cannot
	// stop later evidence forever.
	DeadLetter []EgressSwitchQueued `json:"deadLetter,omitempty"`
	// NextSequence is the next record number per group. It is persisted and
	// only increases, so a restart never reuses a sequence and the control
	// plane never has to guess.
	NextSequence map[string]uint64 `json:"nextSequence,omitempty"`
}

// SelectorDataplane moves one policy group's local selector. The Linux
// implementation is nftSelectorDataplane; tests substitute a recorder.
type SelectorDataplane interface {
	Select(ctx context.Context, groupID string, position domain.SelectorPosition) error
	// Restore installs a position into a group the node had emptied. The
	// normal switch replaces an existing element, which an empty map lacks.
	Restore(ctx context.Context, groupID string, position domain.SelectorPosition) error
	Block(ctx context.Context, groupID string) error
}

// EgressSwitchEngine owns the node's local selector decisions for one published
// plan: durable per-group state, the dataplane switch, and the queue of signed
// observations awaiting the control plane. It never writes intent.
type EgressSwitchEngine struct {
	JournalDirectory string
	TenantID         string
	NodeID           string
	NamespaceID      string
	Key              ed25519.PrivateKey
	Dataplane        SelectorDataplane
	// Observe reports each authorized switch. It is a hook so the engine keeps
	// no metrics dependency; nil records nothing.
	Observe func(domain.EgressSwitchObservation)
}

// DeadLetter returns the retired records kept for inspection. They are never
// retried; the count is reported so an operator sees refused evidence.
func (e EgressSwitchEngine) DeadLetter(planHash string) ([]EgressSwitchQueued, error) {
	if e.JournalDirectory == "" || planHash == "" {
		return nil, ErrEgressSwitchState
	}
	journal, err := openNodeJournal(e.JournalDirectory)
	if err != nil {
		return nil, err
	}
	defer journal.close()
	record, found, err := readEgressSwitchRecord(journal, planHash)
	if err != nil || !found {
		return nil, err
	}
	return record.DeadLetter, nil
}

// Scope is the node this engine is bound to.
func (e EgressSwitchEngine) Scope() domain.NodeRecoveryScope {
	return domain.NodeRecoveryScope{TenantID: e.TenantID, NodeID: e.NodeID, NamespaceID: e.NamespaceID}
}

// Load returns the persisted states of the current plan keyed by group and the
// pending signed queue. States from another plan are dropped: a new release
// invalidates every position and pin.
func (e EgressSwitchEngine) Load(planHash string) (map[string]domain.EgressSwitchState, []EgressSwitchQueued, error) {
	if e.JournalDirectory == "" || planHash == "" {
		return nil, nil, ErrEgressSwitchState
	}
	journal, err := openNodeJournal(e.JournalDirectory)
	if err != nil {
		return nil, nil, err
	}
	defer journal.close()
	return readEgressSwitchJournal(journal, planHash)
}

// Resume aligns the dataplane with the persisted group state after a restart.
// The state, not a replay log, is authoritative: a group whose plan still
// matches is re-applied at its recorded position, and a group from another
// plan is dropped so it restarts from its published initial. Every dataplane
// operation is idempotent, so re-applying a position that already landed is
// harmless and repairing one that did not is the point.
func (e EgressSwitchEngine) Resume(ctx context.Context, planHash string, program domain.LinuxRoutedProgram) (int, error) {
	if ctx == nil || e.JournalDirectory == "" || planHash == "" {
		return 0, ErrEgressSwitchState
	}
	journal, err := openNodeJournal(e.JournalDirectory)
	if err != nil {
		return 0, err
	}
	defer journal.close()
	record, found, err := readEgressSwitchRecord(journal, planHash)
	if err != nil {
		return 0, err
	}
	if !found || record.PlanHash != planHash {
		// Nothing persisted for this version: the published initial is what
		// the version's own install already holds.
		return 0, nil
	}
	applied := 0
	for _, group := range program.Selectors {
		state, ok := record.stateOf(group.ID)
		if !ok || state.PlanHash != planHash {
			continue
		}
		// A recorded state is re-applied even when it equals the initial:
		// the install may not have landed before the crash.
		if err := e.replayState(ctx, state); err != nil {
			// One group that cannot be aligned must not stop the others, and
			// it must not end the process: the next round retries it.
			continue
		}
		applied++
	}
	return applied, nil
}

func (r egressSwitchJournal) stateOf(groupID string) (domain.EgressSwitchState, bool) {
	for _, state := range r.States {
		if state.GroupID == groupID {
			return state, true
		}
	}
	return domain.EgressSwitchState{}, false
}

// replayState re-applies one recorded group state to the dataplane.
func (e EgressSwitchEngine) replayState(ctx context.Context, state domain.EgressSwitchState) error {
	if state.Blocked {
		return e.Dataplane.Block(ctx, state.GroupID)
	}
	return e.Dataplane.Select(ctx, state.GroupID, state.Position)
}

// Reconcile decides every switchable group and, only when a group actually
// changes, writes its new state together with the queued observation in one
// atomic journal write, then applies it. Reporting never blocks switching: a
// full or unreadable queue is coalesced to one snapshot per group, and a
// failed apply rolls that group back to its previous state.
func (e EgressSwitchEngine) Reconcile(ctx context.Context, planHash string, program domain.LinuxRoutedProgram,
	directives map[string]domain.EgressSwitchDirective, pins map[string]domain.EgressSwitchPin,
	health map[string]domain.EgressHealthState, now time.Time,
) (map[string]domain.EgressSwitchState, int, error) {
	if ctx == nil || planHash == "" || now.IsZero() || len(e.Key) != ed25519.PrivateKeySize || nonNilDataplane(e.Dataplane) == false {
		return nil, 0, ErrEgressSwitchState
	}
	journal, err := openNodeJournal(e.JournalDirectory)
	if err != nil {
		return nil, 0, err
	}
	defer journal.close()
	record, found, err := readEgressSwitchRecord(journal, planHash)
	if err != nil {
		return nil, 0, err
	}
	if !found {
		record = egressSwitchJournal{SchemaVersion: egressSwitchJournalSchema, PlanHash: planHash,
			NextSequence: map[string]uint64{}}
	}
	// A new plan invalidates every earlier position: each group restarts at the
	// plan's own initial candidate, and its pin, cap history and cooldown start
	// fresh. Queued evidence is kept so it is still reported.
	if record.PlanHash != planHash {
		record.PlanHash = planHash
		record.States = nil
	}
	states := make(map[string]domain.EgressSwitchState, len(program.Selectors))
	for _, group := range program.Selectors {
		if state, ok := record.stateOf(group.ID); ok && state.PlanHash == planHash {
			states[group.ID] = state
		}
	}
	if record.NextSequence == nil {
		record.NextSequence = map[string]uint64{}
	}

	queued := 0
	var observed []domain.EgressSwitchObservation
	for _, group := range program.Selectors {
		// A group with one candidate has no alternative, so it is not
		// orchestrated at all. A pin for an unknown group is refused with one
		// alert instead of ending the node.
		if !egressswitch.Switchable(len(group.Candidates)) {
			continue
		}
		directive, ok := directives[group.ID]
		if !ok {
			directive = domain.DefaultEgressSwitchDirective()
		}
		if !directive.Valid() {
			return nil, 0, errors.Join(ErrEgressSwitchState, domain.ErrEgressSwitch)
		}
		previous := states[group.ID]
		input := egressswitch.Input{TenantID: e.TenantID, NodeID: e.NodeID, NamespaceID: e.NamespaceID,
			PlanHash: planHash, GroupID: group.ID, Directive: directive, State: previous,
			Candidates: egressCandidates(group, health, now), Now: now, Initial: group.Initial}
		if pin, ok := pins[group.ID]; ok {
			if pin.ValidFor(group.ID, planHash, len(group.Candidates)) {
				input.Pin = &pin
			} else {
				input.PinRejected = true
			}
		}
		decision, err := egressswitch.Decide(input)
		if err != nil {
			return nil, 0, errors.Join(ErrEgressSwitchState, err)
		}
		if !decision.NewState.ValidFor(planHash, len(group.Candidates)) {
			return nil, 0, errors.Join(ErrEgressSwitchState, domain.ErrEgressSwitch)
		}
		// A round that changed nothing writes nothing: a steady group does
		// not rewrite the journal every interval.
		if decision.Action == egressswitch.ActionNone && len(decision.Alerts) == 0 &&
			sameEgressSwitchState(previous, decision.NewState) {
			continue
		}
		next := decision.NewState
		next.Sequence = record.nextSequence(group.ID)
		record.setNextSequence(group.ID, next.Sequence+1)
		if decision.Observation != nil {
			decision.Observation.Sequence = next.Sequence
		}
		for index := range decision.Alerts {
			next.Sequence++
			record.setNextSequence(group.ID, next.Sequence+1)
			decision.Alerts[index].Sequence = next.Sequence
		}
		// The state and its records are one atomic write. If it cannot be
		// written, this group is untouched and the round fails only for it.
		queuedRecord := make([]EgressSwitchQueued, 0, len(decision.Alerts)+1)
		if decision.Observation != nil {
			signed, err := domain.SignEgressSwitchObservation(*decision.Observation, e.Key)
			if err != nil {
				continue
			}
			raw, err := json.Marshal(signed)
			if err != nil {
				continue
			}
			queuedRecord = append(queuedRecord, EgressSwitchQueued{GroupID: group.ID, PlanHash: planHash,
				Sequence: decision.Observation.Sequence, Observation: true, Raw: raw})
		}
		for _, alert := range decision.Alerts {
			signed, err := domain.SignEgressSwitchAlert(alert, e.Key)
			if err != nil {
				continue
			}
			raw, err := json.Marshal(signed)
			if err != nil {
				continue
			}
			queuedRecord = append(queuedRecord, EgressSwitchQueued{GroupID: group.ID, PlanHash: planHash,
				Sequence: alert.Sequence, Observation: false, Raw: raw})
		}
		record.putState(group.ID, next)
		record.enqueue(queuedRecord)
		if err := journal.writeRecord(egressSwitchJournalFile, maxEgressSwitchJournalBytes, record); err != nil {
			// The journal refused the round: this group keeps its previous
			// state and the next round retries it. Other groups are unaffected.
			record.putState(group.ID, previous)
			record.dropQueued(queuedRecord)
			record.restoreNextSequence(group.ID, next.Sequence)
			continue
		}
		states[group.ID] = next
		if err := e.apply(ctx, group, previous, decision); err != nil {
			// The dataplane rejected the change. Roll the group back and
			// record the revert, so the persisted state matches the dataplane.
			rollback := previous
			if rollback.GroupID == "" {
				// The group had no recorded state, so rolling it back means
				// the version's own initial position, which is what the
				// dataplane still holds.
				rollback = domain.EgressSwitchState{GroupID: group.ID, PlanHash: planHash,
					Position: group.Initial, Since: now, Sequence: next.Sequence}
			}
			states[group.ID] = rollback
			record.putState(group.ID, rollback)
			e.enqueueRevert(&record, group.ID, planHash, rollback)
			_ = journal.writeRecord(egressSwitchJournalFile, maxEgressSwitchJournalBytes, record)
			continue
		}
		queued += len(queuedRecord)
		if decision.Observation != nil {
			observed = append(observed, *decision.Observation)
		}
	}
	if err := journal.writeRecord(egressSwitchJournalFile, maxEgressSwitchJournalBytes, record); err != nil {
		return nil, 0, err
	}
	if e.Observe != nil {
		for _, observation := range observed {
			e.Observe(observation)
		}
	}
	return states, queued, nil
}

// nextSequence returns this group's next record number, at least 1.
func (r egressSwitchJournal) nextSequence(groupID string) uint64 {
	if sequence := r.NextSequence[groupID]; sequence != 0 {
		return sequence
	}
	// A journal written before sequences were tracked restarts at 1 for the
	// group; the state's own sequence is already persisted there.
	for _, state := range r.States {
		if state.GroupID == groupID && state.Sequence != 0 {
			return state.Sequence + 1
		}
	}
	return 1
}

func (r *egressSwitchJournal) setNextSequence(groupID string, sequence uint64) {
	if r.NextSequence == nil {
		r.NextSequence = map[string]uint64{}
	}
	r.NextSequence[groupID] = sequence
}

func (r *egressSwitchJournal) restoreNextSequence(groupID string, sequence uint64) {
	if state, ok := r.stateOf(groupID); ok && state.Sequence != 0 {
		r.setNextSequence(groupID, state.Sequence+1)
		return
	}
	r.setNextSequence(groupID, sequence)
}

// putState replaces one group's persisted state. The group is named
// explicitly, because a rollback restores a state that may be empty.
func (r *egressSwitchJournal) putState(groupID string, state domain.EgressSwitchState) {
	if state.GroupID == "" {
		// No previous state exists: the group is simply removed.
		r.dropState(groupID)
		return
	}
	for index := range r.States {
		if r.States[index].GroupID == groupID {
			r.States[index] = state
			return
		}
	}
	r.States = append(r.States, state)
}

func (r *egressSwitchJournal) dropState(groupID string) {
	for index := range r.States {
		if r.States[index].GroupID == groupID {
			r.States = slices.Delete(r.States, index, index+1)
			return
		}
	}
}

// enqueue appends records, coalescing per group when the queue is full: the
// newest observation for a group replaces the group's older queued records and
// carries a gap marker, so a slow control plane never blocks switching and
// never grows the journal without bound.
func (r *egressSwitchJournal) enqueue(items []EgressSwitchQueued) {
	r.Queue = append(r.Queue, items...)
	if len(r.Queue) <= MaxEgressSwitchQueue {
		return
	}
	for _, item := range items {
		if !item.Observation {
			continue
		}
		r.coalesce(item.GroupID)
	}
	if len(r.Queue) > MaxEgressSwitchQueue {
		// Only alerts for one group remain: drop the oldest, which is the
		// least useful evidence once the control plane catches up.
		r.Queue = r.Queue[len(r.Queue)-MaxEgressSwitchQueue:]
	}
}

// coalesce drops one group's older queued records, keeping its newest
// observation and marking it as a gap snapshot.
func (r *egressSwitchJournal) coalesce(groupID string) {
	kept := make([]EgressSwitchQueued, 0, len(r.Queue))
	var newest *EgressSwitchQueued
	for _, item := range r.Queue {
		if item.GroupID != groupID || !item.Observation {
			kept = append(kept, item)
			continue
		}
		copy := item
		newest = &copy
	}
	if newest == nil {
		r.Queue = kept
		return
	}
	var observation domain.SignedEgressSwitchObservation
	if json.Unmarshal(newest.Raw, &observation) != nil {
		r.Queue = kept
		return
	}
	observation.Observation.Gap = true
	raw, err := json.Marshal(observation)
	if err != nil {
		r.Queue = kept
		return
	}
	newest.Raw = raw
	r.Queue = append(kept, *newest)
}

func (r *egressSwitchJournal) dropQueued(items []EgressSwitchQueued) {
	for _, item := range items {
		for index := 0; index < len(r.Queue); index++ {
			if sameEgressSwitchQueued(r.Queue[index], item) {
				r.Queue = slices.Delete(r.Queue, index, index+1)
				break
			}
		}
	}
}

// enqueueRevert records that a group's change was rolled back because the
// dataplane refused it, so the control plane sees the state that actually holds.
func (e EgressSwitchEngine) enqueueRevert(r *egressSwitchJournal, groupID, planHash string,
	previous domain.EgressSwitchState,
) {
	sequence := r.nextSequence(groupID)
	r.setNextSequence(groupID, sequence+1)
	observation := domain.EgressSwitchObservation{SchemaVersion: domain.EgressSwitchObservationVersion,
		TenantID: e.TenantID, NodeID: e.NodeID, NamespaceID: e.NamespaceID, PlanHash: planHash,
		GroupID: groupID, Sequence: sequence, Reason: "apply-failed", Blocked: previous.Blocked,
		ObservedAt: time.Now().UTC().Format(time.RFC3339Nano), Mode: domain.EgressSwitchAuto,
		Evidence: domain.EgressSwitchEvidence{FromPhase: domain.EgressHealthHealthy,
			FromObservedAt: time.Now().UTC(), ToPhase: domain.EgressHealthHealthy,
			ToObservedAt: time.Now().UTC()}}
	if !previous.Blocked {
		observation.ToPosition = previous.Position
	}
	signed, err := domain.SignEgressSwitchObservation(observation, e.Key)
	if err != nil {
		return
	}
	if raw, err := json.Marshal(signed); err == nil {
		r.Queue = append(r.Queue, EgressSwitchQueued{GroupID: groupID, PlanHash: planHash,
			Sequence: sequence, Observation: true, Raw: raw})
	}
}

// Deliver sends queued records in order. The journal lock is held only to read
// the next record and to confirm it, never across the RPC: a slow or offline
// control plane must not block the decision loop from persisting a switch.
func (e EgressSwitchEngine) Deliver(ctx context.Context, planHash string, send func(context.Context, EgressSwitchQueued) error) (int, error) {
	if ctx == nil || planHash == "" || send == nil {
		return 0, ErrEgressSwitchState
	}
	delivered := 0
	for {
		next, ok, err := e.nextQueued(planHash)
		if err != nil || !ok {
			return delivered, err
		}
		if err := send(ctx, next); err != nil {
			if errors.Is(err, ErrEgressSwitchRejected) {
				// The control plane proved the record unacceptable. Retrying
				// would block every later record, so it moves to the local
				// dead letter and delivery continues.
				if err := e.confirmDelivered(planHash, next, true); err != nil {
					return delivered, err
				}
				delivered++
				continue
			}
			return delivered, err
		}
		if err := e.confirmDelivered(planHash, next, false); err != nil {
			return delivered, err
		}
		delivered++
	}
}

// nextQueued reads the head of the durable queue under the lock and returns it
// with the lock released.
func (e EgressSwitchEngine) nextQueued(planHash string) (EgressSwitchQueued, bool, error) {
	journal, err := openNodeJournal(e.JournalDirectory)
	if err != nil {
		return EgressSwitchQueued{}, false, err
	}
	defer journal.close()
	record, found, err := readEgressSwitchRecord(journal, planHash)
	if err != nil || !found || len(record.Queue) == 0 {
		return EgressSwitchQueued{}, false, err
	}
	return record.Queue[0], true, nil
}

// sameEgressSwitchQueued compares the identity of two queued records. The raw
// bytes decide, because the same sequence can only name one record.
func sameEgressSwitchQueued(a, b EgressSwitchQueued) bool {
	return a.GroupID == b.GroupID && a.PlanHash == b.PlanHash && a.Sequence == b.Sequence &&
		a.Observation == b.Observation && bytes.Equal(a.Raw, b.Raw)
}

// confirmDelivered removes the acknowledged record from the queue under a fresh
// lock. A record that is no longer the head is left alone, because another
// writer already advanced the queue.
func (e EgressSwitchEngine) confirmDelivered(planHash string, item EgressSwitchQueued, rejected bool) error {
	journal, err := openNodeJournal(e.JournalDirectory)
	if err != nil {
		return err
	}
	defer journal.close()
	record, found, err := readEgressSwitchRecord(journal, planHash)
	if err != nil || !found || len(record.Queue) == 0 || !sameEgressSwitchQueued(record.Queue[0], item) {
		return err
	}
	record.Queue = record.Queue[1:]
	if rejected {
		record.DeadLetter = append(record.DeadLetter, item)
		if len(record.DeadLetter) > MaxEgressSwitchDeadLetter {
			record.DeadLetter = record.DeadLetter[len(record.DeadLetter)-MaxEgressSwitchDeadLetter:]
		}
	}
	return journal.writeRecord(egressSwitchJournalFile, maxEgressSwitchJournalBytes, record)
}

func (e EgressSwitchEngine) apply(ctx context.Context, group domain.LinuxSelectorGroup, previous domain.EgressSwitchState,
	decision egressswitch.Decision,
) error {
	switch decision.Action {
	case egressswitch.ActionNone:
		return nil
	case egressswitch.ActionSwitch:
		if previous.Blocked {
			return e.Dataplane.Restore(ctx, group.ID, decision.Position)
		}
		return e.Dataplane.Select(ctx, group.ID, decision.Position)
	case egressswitch.ActionBlock:
		return e.Dataplane.Block(ctx, group.ID)
	default:
		return ErrEgressSwitchState
	}
}

// sameEgressSwitchState compares the persisted part of two states, ignoring
// the sequence that a change would advance.
func sameEgressSwitchState(previous, next domain.EgressSwitchState) bool {
	previous.Sequence, next.Sequence = 0, 0
	return reflect.DeepEqual(previous, next)
}

func nonNilDataplane(dataplane SelectorDataplane) bool {
	switch value := dataplane.(type) {
	case nil:
		return false
	default:
		return value != nil
	}
}

// NFTSwitchDataplane applies decisions to the published nftables selector of
// one routed program. It is the production implementation of
// SelectorDataplane.
type NFTSwitchDataplane struct {
	NFTPath string
	Tenant  string
	Leases  linuxnft.RoutedLease
	Program domain.LinuxRoutedProgram
}

func (d NFTSwitchDataplane) Select(ctx context.Context, groupID string, position domain.SelectorPosition) error {
	return linuxnft.SetSelector(ctx, d.NFTPath, d.Tenant, d.Leases, d.Program, groupID, position)
}

func (d NFTSwitchDataplane) Restore(ctx context.Context, groupID string, position domain.SelectorPosition) error {
	return linuxnft.SetSelectorFromEmpty(ctx, d.NFTPath, d.Tenant, d.Leases, d.Program, groupID, position)
}

func (d NFTSwitchDataplane) Block(ctx context.Context, groupID string) error {
	return linuxnft.ClearSelector(ctx, d.NFTPath, d.Tenant, d.Leases, d.Program, groupID)
}

// egressCandidates projects one group's approved order with the latest probe
// evidence. A candidate with no evidence at all is suspect: nothing has proven
// it usable yet, and unproven is never healthy.
func egressCandidates(group domain.LinuxSelectorGroup, health map[string]domain.EgressHealthState, now time.Time) []egressswitch.Candidate {
	candidates := make([]egressswitch.Candidate, 0, len(group.Candidates))
	for _, candidate := range group.Candidates {
		state, ok := health[candidate.EgressID]
		projected := egressswitch.Candidate{Position: candidate.Position, EgressID: candidate.EgressID,
			Phase: domain.EgressHealthSuspect, ObservedAt: now}
		if ok && state.LastResult.Valid() && !state.LastResult.ObservedAt.IsZero() {
			projected.Phase, projected.ObservedAt = state.Phase, state.LastResult.ObservedAt
			projected.Failure = state.LastResult.Failure
			// The return cooldown is measured from when this candidate
			// became healthy, which the health machine records.
			projected.ChangedAt = state.ChangedAt
		}
		candidates = append(candidates, projected)
	}
	return candidates
}

func readEgressSwitchRecord(journal *nodeJournal, planHash string) (egressSwitchJournal, bool, error) {
	var record egressSwitchJournal
	found, err := journal.readRecord(egressSwitchJournalFile, maxEgressSwitchJournalBytes, &record)
	if err != nil || !found {
		return egressSwitchJournal{}, false, err
	}
	if record.SchemaVersion != egressSwitchJournalSchema || len(record.PlanHash) != 64 ||
		len(record.States) > maxEgressSwitchGroups || len(record.Queue) > MaxEgressSwitchQueue ||
		len(record.DeadLetter) > MaxEgressSwitchDeadLetter {
		return egressSwitchJournal{}, false, ErrEgressSwitchState
	}
	return record, true, nil
}

// readEgressSwitchJournal keeps states that still belong to this plan. A state
// from an older release is dropped; the group restarts at the published initial
// position.
func readEgressSwitchJournal(journal *nodeJournal, planHash string) (map[string]domain.EgressSwitchState, []EgressSwitchQueued, error) {
	record, found, err := readEgressSwitchRecord(journal, planHash)
	if err != nil {
		return nil, nil, err
	}
	if !found || record.PlanHash != planHash {
		return map[string]domain.EgressSwitchState{}, nil, nil
	}
	states := make(map[string]domain.EgressSwitchState, len(record.States))
	for _, state := range record.States {
		if state.PlanHash == planHash {
			states[state.GroupID] = state
		}
	}
	return states, record.Queue, nil
}

// maxEgressSwitchGroups bounds a restored record; a corrupted file cannot claim
// unbounded groups.
const maxEgressSwitchGroups = 4096

// ConfirmedRoutedProgram returns the program the routed executor confirmed for
// the given plan. The switch never re-derives candidates from intent; it can
// only move inside what this node already installed.
func (e RoutedExecutor) ConfirmedRoutedProgram(planHash string) (domain.LinuxRoutedProgram, error) {
	if planHash == "" {
		return domain.LinuxRoutedProgram{}, ErrEgressSwitchState
	}
	journal, err := openNodeJournal(e.JournalDirectory)
	if err != nil {
		return domain.LinuxRoutedProgram{}, err
	}
	defer journal.close()
	record, err := e.routedJournalForReceipt(journal)
	if err != nil || record.Program == nil || record.ClassifierDigest == "" || record.Permit.PlanHash != planHash {
		return domain.LinuxRoutedProgram{}, ErrEgressSwitchState
	}
	return *record.Program, nil
}

// SignedRoutedObservation reads the exact confirmed plan hash from the routed
// journal, so a switch watch can refuse a plan it did not install.
func (e RoutedExecutor) SignedRoutedPlanHash() (string, error) {
	journal, err := openNodeJournal(e.JournalDirectory)
	if err != nil {
		return "", err
	}
	defer journal.close()
	record, err := e.routedJournalForReceipt(journal)
	if err != nil || record.Program == nil {
		return "", ErrEgressSwitchState
	}
	return record.Permit.PlanHash, nil
}

// EgressSwitchDrift compares the installed selector with the position the node
// last authorized. A difference is external drift: the node did not choose it,
// so it is reported as a conflict and never adopted. A group that the node
// itself blocked (empty element) matches a blocked state.
func (e EgressSwitchEngine) EgressSwitchDrift(ctx context.Context, planHash string, program domain.LinuxRoutedProgram,
	read func(context.Context, string) (domain.SelectorPosition, bool, error),
) ([]domain.SignedEgressSwitchConflict, error) {
	if ctx == nil || planHash == "" || read == nil || len(e.Key) != ed25519.PrivateKeySize {
		return nil, ErrEgressSwitchState
	}
	states, _, err := e.Load(planHash)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	var conflicts []domain.SignedEgressSwitchConflict
	for _, group := range program.Selectors {
		state, ok := states[group.ID]
		if !ok {
			// No authorized position yet: the plan's own initial element is
			// the only approved value.
			state = domain.EgressSwitchState{Position: group.Initial}
		}
		position, present, err := read(ctx, group.ID)
		if err != nil {
			return nil, err
		}
		if present == !state.Blocked && (!present || position == state.Position) {
			continue
		}
		expected := state.Position
		observed := position
		conflict := domain.EgressSwitchConflict{SchemaVersion: domain.EgressSwitchConflictVersion,
			TenantID: e.TenantID, NodeID: e.NodeID, NamespaceID: e.NamespaceID, PlanHash: planHash, GroupID: group.ID,
			ObservedAt: now.Format(time.RFC3339Nano), ExpectedPosition: expected, ExpectedBlocked: state.Blocked,
			ObservedBlocked: !present,
			NativeDigest:    egressSwitchDriftDigest(planHash, group.ID, expected, position, present, state.Blocked)}
		if present {
			conflict.ObservedPosition = observed
		}
		signed, err := domain.SignEgressSwitchConflict(conflict, e.Key)
		if err != nil {
			return nil, ErrEgressSwitchState
		}
		conflicts = append(conflicts, signed)
	}
	return conflicts, nil
}

func egressSwitchDriftDigest(planHash, group string, expected, observed domain.SelectorPosition, present, expectedBlocked bool) string {
	raw, _ := json.Marshal(struct {
		Plan     string                  `json:"plan"`
		Group    string                  `json:"group"`
		Expected domain.SelectorPosition `json:"expected"`
		Observed domain.SelectorPosition `json:"observed"`
		Present  bool                    `json:"present"`
		Blocked  bool                    `json:"blocked"`
	}{planHash, group, expected, observed, present, expectedBlocked})
	sum := sha256.Sum256(append([]byte("switchyard.egress-switch-drift.v1\x00"), raw...))
	return hex.EncodeToString(sum[:])
}

const egressSwitchDirectiveFile = "egress-switch-directive.json"
const maxEgressSwitchDirectiveBytes = 64 << 10

// egressSwitchDirectiveRecord is the node's persisted operator directives for
// one plan. A directive from another plan is invalid: a new version never
// inherits a stale choice.
type egressSwitchDirectiveRecord struct {
	SchemaVersion string                                       `json:"schemaVersion"`
	PlanHash      string                                       `json:"planHash"`
	Directives    map[string]domain.EgressSwitchGroupDirective `json:"directives"`
}

const egressSwitchDirectiveSchema = "switchyard.node-egress-switch-directive.v1"

// LoadEgressSwitchDirectives returns the persisted operator directives of one
// plan keyed by group. Directives from another plan are dropped, and an
// expired directive is returned as a release so the group falls back to the
// site default without waiting for a new command.
func (e EgressSwitchEngine) effectiveDirective(directive domain.EgressSwitchGroupDirective,
	now time.Time,
) domain.EgressSwitchGroupDirective {
	if directive.ValidAt(now) {
		return directive
	}
	// Expiry is a release: the group keeps its mode and cap but its pin is
	// gone, which is exactly what the directive said before it lapsed.
	directive.Pin, directive.Clear = nil, true
	return directive
}
func (e EgressSwitchEngine) LoadEgressSwitchDirectives(planHash string) (map[string]domain.EgressSwitchGroupDirective, error) {
	if e.JournalDirectory == "" || planHash == "" {
		return nil, ErrEgressSwitchState
	}
	journal, err := openNodeJournal(e.JournalDirectory)
	if err != nil {
		return nil, err
	}
	defer journal.close()
	var record egressSwitchDirectiveRecord
	found, err := journal.readRecord(egressSwitchDirectiveFile, maxEgressSwitchDirectiveBytes, &record)
	if err != nil {
		return nil, err
	}
	if !found || record.SchemaVersion != egressSwitchDirectiveSchema || record.PlanHash != planHash {
		return map[string]domain.EgressSwitchGroupDirective{}, nil
	}
	directives := make(map[string]domain.EgressSwitchGroupDirective, len(record.Directives))
	now := time.Now()
	for group, directive := range record.Directives {
		if group != directive.GroupID || directive.PlanHash != planHash || !directive.Valid() {
			continue
		}
		// A directive that has expired is a release: the gesture it recorded
		// ends, and the group returns to its site default without a command.
		directives[group] = e.effectiveDirective(directive, now)
	}
	return directives, nil
}

// ApplyEgressSwitchDirective verifies one signed operator command, persists it
// for this plan, and returns the directives now in force. The signature, the
// plan version and a strictly newer per-group version are all required: a
// replayed or reordered directive can never undo a newer choice.
func (e EgressSwitchEngine) ApplyEgressSwitchDirective(ctx context.Context, planHash string,
	signed domain.SignedEgressSwitchGroupDirective, signer domain.NodeRecoverySigner, now time.Time,
	groups map[string]bool,
) (map[string]domain.EgressSwitchGroupDirective, error) {
	if ctx == nil || planHash == "" || now.IsZero() || e.JournalDirectory == "" {
		return nil, ErrEgressSwitchDirective
	}
	directive := signed.Directive
	if signed.Verify(signer) != nil || directive.PlanHash != planHash || signer.Scope.TenantID != e.TenantID ||
		signer.Scope.NodeID != e.NodeID || signer.Scope.NamespaceID != e.NamespaceID ||
		!directive.ValidAt(now) || !groups[directive.GroupID] {
		return nil, ErrEgressSwitchDirective
	}
	journal, err := openNodeJournal(e.JournalDirectory)
	if err != nil {
		return nil, err
	}
	defer journal.close()
	var record egressSwitchDirectiveRecord
	found, err := journal.readRecord(egressSwitchDirectiveFile, maxEgressSwitchDirectiveBytes, &record)
	if err != nil {
		return nil, err
	}
	if !found || record.SchemaVersion != egressSwitchDirectiveSchema || record.PlanHash != planHash {
		record = egressSwitchDirectiveRecord{SchemaVersion: egressSwitchDirectiveSchema, PlanHash: planHash,
			Directives: map[string]domain.EgressSwitchGroupDirective{}}
	}
	if record.Directives == nil {
		record.Directives = map[string]domain.EgressSwitchGroupDirective{}
	}
	// A directive only ever moves forward. An equal version is an idempotent
	// replay and an older one is stale; neither changes the node.
	if previous, ok := record.Directives[directive.GroupID]; ok && directive.Version <= previous.Version {
		if directive.Version == previous.Version {
			return record.Directives, nil
		}
		return nil, ErrEgressSwitchDirective
	}
	record.Directives[directive.GroupID] = directive
	if err := journal.writeRecord(egressSwitchDirectiveFile, maxEgressSwitchDirectiveBytes, record); err != nil {
		return nil, err
	}
	return record.Directives, nil
}

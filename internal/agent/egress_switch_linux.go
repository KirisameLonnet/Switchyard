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
	"fmt"
	"maps"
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
	ErrEgressSwitchState      = errors.New("node egress switch state requires reconciliation")
	ErrEgressSwitchStateReset = errors.New("invalid egress switch state reset to published initial")
	// ErrEgressSwitchRejected reports a record the control plane refused as
	// unacceptable (a failed precondition). It is not retried; the node moves
	// it to the local dead letter so later evidence still flows.
	ErrEgressSwitchRejected = errors.New("egress switch record rejected by the control plane")
	// ErrEgressSwitchDirective reports an operator command that is unsigned,
	// expired, or for another plan or group.
	ErrEgressSwitchDirective = domain.ErrEgressSwitchDirective
	ErrEgressSwitchQueue     = errors.New("node egress switch report queue is full")
	errEgressSwitchApply     = errors.New("egress switch apply failed and was rolled back")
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
	SchemaVersion string                    `json:"schemaVersion"`
	PlanHash      string                    `json:"planHash"`
	States        []egressSwitchStateRecord `json:"states"`
	Queue         []EgressSwitchQueued      `json:"queue"`
	// DeadLetter holds records the control plane refused as unacceptable. They
	// are kept for inspection and never retried, so one rejected record cannot
	// stop later evidence forever.
	DeadLetter []EgressSwitchQueued `json:"deadLetter,omitempty"`
	// NextSequence is the next record number per group. It is persisted and
	// only increases, so a restart never reuses a sequence and the control
	// plane never has to guess.
	NextSequence map[string]uint64 `json:"nextSequence,omitempty"`
}

// egressSwitchStateRecord keeps a malformed but identifiable group entry
// readable so it can be repaired without losing the rest of the journal.
type egressSwitchStateRecord struct {
	domain.EgressSwitchState
	corrupt json.RawMessage
}

func (s *egressSwitchStateRecord) UnmarshalJSON(raw []byte) error {
	var state domain.EgressSwitchState
	if err := json.Unmarshal(raw, &state); err != nil {
		var identity struct {
			GroupID  string `json:"groupId"`
			Sequence uint64 `json:"sequence"`
		}
		if json.Unmarshal(raw, &identity) != nil || identity.GroupID == "" {
			return err
		}
		*s = egressSwitchStateRecord{
			EgressSwitchState: domain.EgressSwitchState{GroupID: identity.GroupID, Sequence: identity.Sequence},
			corrupt:           slices.Clone(raw),
		}
		return nil
	}
	*s = egressSwitchStateRecord{EgressSwitchState: state}
	return nil
}

func (s egressSwitchStateRecord) MarshalJSON() ([]byte, error) {
	if s.corrupt != nil {
		return s.corrupt, nil
	}
	return json.Marshal(s.EgressSwitchState)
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

type selectorStateReader interface {
	Read(ctx context.Context, groupID string) (domain.SelectorPosition, bool, error)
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
	// GroupReady and GroupResult let the watch schedule retries independently.
	// GroupResult receives nil on a successful round, or StateReset when a
	// damaged group was recovered.
	GroupReady   func(groupID string, now time.Time) bool
	GroupResult  func(groupID string, now time.Time, err error)
	Conflict     func(domain.SignedEgressSwitchConflict)
	writeJournal func(*nodeJournal, egressSwitchJournal) error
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

func (e EgressSwitchEngine) openJournal(ctx context.Context) (*nodeJournal, error) {
	for {
		journal, err := openNodeJournal(e.JournalDirectory)
		if !errors.Is(err, ErrJournalBusy) {
			return journal, err
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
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
	journal, err := e.openJournal(ctx)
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
	var failures error
	now := time.Now().UTC()
	for _, group := range program.Selectors {
		state, ok := record.stateOf(group.ID)
		if !ok || !state.ValidFor(planHash, len(group.Candidates)) {
			continue
		}
		if _, ok := e.Dataplane.(selectorStateReader); ok {
			err = e.alignState(ctx, state, now, true)
		} else {
			err = e.replayState(ctx, state)
		}
		if err != nil {
			if e.GroupResult != nil {
				e.GroupResult(group.ID, now, err)
			} else {
				failures = errors.Join(failures, err)
			}
			continue
		}
		applied++
	}
	return applied, failures
}

func (r egressSwitchJournal) stateOf(groupID string) (domain.EgressSwitchState, bool) {
	var latest domain.EgressSwitchState
	var found bool
	for _, state := range r.States {
		if state.GroupID != groupID {
			continue
		}
		if found {
			// Two records for one group cannot authorize a position.
			latest.Since = time.Time{}
			latest.Sequence = max(latest.Sequence, state.Sequence)
		} else {
			latest, found = state.EgressSwitchState, true
		}
	}
	return latest, found
}

// replayState re-applies one recorded group state to the dataplane.
func (e EgressSwitchEngine) replayState(ctx context.Context, state domain.EgressSwitchState) error {
	if state.Blocked {
		return e.Dataplane.Block(ctx, state.GroupID)
	}
	return e.Dataplane.Select(ctx, state.GroupID, state.Position)
}

// alignState verifies the native element and restores the authorized position
// using the operation appropriate for a populated or empty selector.
func (e EgressSwitchEngine) alignState(ctx context.Context, state domain.EgressSwitchState, now time.Time, report bool) error {
	reader, ok := e.Dataplane.(selectorStateReader)
	if !ok {
		return nil
	}
	position, present, err := reader.Read(ctx, state.GroupID)
	if err != nil {
		return err
	}
	if matchesSwitchState(state, position, present) {
		return nil
	}
	var signErr error
	if report && e.Conflict != nil {
		var signed domain.SignedEgressSwitchConflict
		signed, signErr = e.signDrift(state, position, present, now)
		if signErr == nil {
			e.Conflict(signed)
		}
	}
	if !present {
		err = e.Dataplane.Restore(ctx, state.GroupID, state.Position)
	} else {
		err = e.replayState(ctx, state)
	}
	return errors.Join(signErr, err)
}

func matchesSwitchState(state domain.EgressSwitchState, position domain.SelectorPosition, present bool) bool {
	return present == !state.Blocked && (!present || position == state.Position)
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
	journal, err := e.openJournal(ctx)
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
	dirty := record.PlanHash != planHash
	if dirty {
		record.PlanHash = planHash
		record.States = nil
	}
	states := make(map[string]domain.EgressSwitchState, len(program.Selectors))
	for _, group := range program.Selectors {
		if state, ok := record.stateOf(group.ID); ok && state.ValidFor(planHash, len(group.Candidates)) {
			states[group.ID] = state
		}
	}
	if record.NextSequence == nil {
		record.NextSequence = map[string]uint64{}
	}

	queued := 0
	var unreported error
	var observed []domain.EgressSwitchObservation
	for _, group := range program.Selectors {
		// A group with one candidate has no alternative, so it is not
		// orchestrated at all. A pin for an unknown group is refused with one
		// alert instead of ending the node.
		if !egressswitch.Switchable(len(group.Candidates)) || e.GroupReady != nil && !e.GroupReady(group.ID, now) {
			continue
		}
		groupErr := func() error {
			previous, exists := record.stateOf(group.ID)
			if exists && !previous.ValidFor(planHash, len(group.Candidates)) {
				repaired := record.clone()
				sequence := repaired.nextSequence(group.ID)
				previous = domain.EgressSwitchState{GroupID: group.ID, PlanHash: planHash,
					Position: group.Initial, Since: now.UTC(), Sequence: sequence}
				if !previous.ValidFor(planHash, len(group.Candidates)) {
					return ErrEgressSwitchState
				}
				initial := egressCandidates(group, health, now)[group.Initial]
				alert := domain.EgressSwitchAlert{SchemaVersion: domain.EgressSwitchAlertVersion,
					TenantID: e.TenantID, NodeID: e.NodeID, NamespaceID: e.NamespaceID,
					GroupID: group.ID, PlanHash: planHash, Sequence: sequence,
					ObservedAt: now.UTC().Format(time.RFC3339Nano), Kind: domain.EgressSwitchStateReset,
					Position: initial.Position, EgressID: initial.EgressID, Reason: ErrEgressSwitchStateReset.Error(),
					Evidence: domain.EgressSwitchEvidence{FromPhase: initial.Phase, ToPhase: initial.Phase,
						FromObservedAt: initial.ObservedAt, ToObservedAt: initial.ObservedAt,
						FromFailure: initial.Failure, ToFailure: initial.Failure},
				}
				item, err := e.encodeAlert(alert)
				if err != nil {
					return err
				}
				if err := e.enqueue(&repaired, []EgressSwitchQueued{item}); err != nil {
					return err
				}
				var repairErr error
				if _, ok := e.Dataplane.(selectorStateReader); ok {
					repairErr = e.alignState(ctx, previous, now, true)
				} else {
					repairErr = e.replayState(ctx, previous)
				}
				if repairErr != nil {
					return repairErr
				}
				repaired.putState(group.ID, previous)
				repaired.setNextSequence(group.ID, sequence+1)
				if err := e.saveJournal(journal, repaired); err != nil {
					return err
				}
				record, states[group.ID], dirty = repaired, previous, false
				queued++
				if e.GroupResult != nil {
					e.GroupResult(group.ID, now, ErrEgressSwitchStateReset)
				}
				return nil
			}
			expected := previous
			if expected.GroupID == "" {
				expected = domain.EgressSwitchState{GroupID: group.ID, PlanHash: planHash, Position: group.Initial}
			}
			if err := e.alignState(ctx, expected, now, true); err != nil {
				return err
			}
			directive, ok := directives[group.ID]
			if !ok {
				directive = domain.DefaultEgressSwitchDirective()
			}
			if !directive.Valid() {
				return errors.Join(ErrEgressSwitchState, domain.ErrEgressSwitch)
			}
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
				return errors.Join(ErrEgressSwitchState, err)
			}
			if !decision.NewState.ValidFor(planHash, len(group.Candidates)) {
				return errors.Join(ErrEgressSwitchState, domain.ErrEgressSwitch)
			}
			// A round that changed nothing writes nothing: a steady group does
			// not rewrite the journal every interval.
			if decision.Action == egressswitch.ActionNone && len(decision.Alerts) == 0 &&
				sameEgressSwitchState(previous, decision.NewState) {
				return nil
			}
			next := decision.NewState
			sequence := record.nextSequence(group.ID)
			next.Sequence = sequence
			if decision.Observation != nil {
				decision.Observation.Sequence = sequence
				sequence++
			}
			for index := range decision.Alerts {
				next.Sequence = sequence
				decision.Alerts[index].Sequence = sequence
				sequence++
			}
			// An initial state needs a nonzero sequence even before its first
			// observation. Reserve that number as part of the same write.
			if len(decision.Alerts) == 0 && decision.Observation == nil {
				if previous.GroupID != "" {
					next.Sequence = previous.Sequence
				} else {
					sequence++
				}
			}
			queuedRecord := make([]EgressSwitchQueued, 0, len(decision.Alerts)+1)
			if decision.Observation != nil {
				raw, err := e.encodeObservation(*decision.Observation)
				if err != nil {
					return fmt.Errorf("encode signed egress switch observation: %w", err)
				}
				queuedRecord = append(queuedRecord, EgressSwitchQueued{GroupID: group.ID, PlanHash: planHash,
					Sequence: decision.Observation.Sequence, Observation: true, Raw: raw})
			}
			for _, alert := range decision.Alerts {
				item, err := e.encodeAlert(alert)
				if err != nil {
					return err
				}
				queuedRecord = append(queuedRecord, item)
			}
			staged := record.clone()
			staged.setNextSequence(group.ID, sequence)
			updated := staged.clone()
			updated.putState(group.ID, next)
			if err := e.enqueue(&updated, queuedRecord); err != nil {
				return err
			}
			if decision.Action != egressswitch.ActionNone {
				// Write the prior snapshot and reserve sequence numbers before
				// touching nft. A crash or failed final write leaves Resume an
				// authorized position and Deliver only confirmed observations.
				rollback := previous
				if rollback.GroupID == "" {
					rollback = domain.EgressSwitchState{GroupID: group.ID, PlanHash: planHash,
						Position: group.Initial, Since: now.UTC(), Sequence: next.Sequence}
				}
				staged.putState(group.ID, rollback)
				if err := e.saveJournal(journal, staged); err != nil {
					return err
				}
				dirty = false
				record, states[group.ID] = staged, rollback
				if applyErr := e.apply(ctx, group, previous, decision); applyErr != nil {
					if repairErr := e.alignState(ctx, rollback, now, false); repairErr != nil {
						return errors.Join(applyErr, repairErr)
					}
					reverted := staged.clone()
					err := e.enqueueRevert(&reverted, group, rollback, *decision.Observation)
					if err == nil {
						err = e.saveJournal(journal, reverted)
					}
					if err != nil {
						return errors.Join(applyErr, err)
					}
					record = reverted
					return errors.Join(errEgressSwitchApply, applyErr)
				}
			}
			if err := e.saveJournal(journal, updated); err != nil {
				if decision.Action != egressswitch.ActionNone {
					rollback := states[group.ID]
					if next.Blocked && !rollback.Blocked {
						err = errors.Join(err, e.Dataplane.Restore(ctx, group.ID, rollback.Position))
					} else {
						err = errors.Join(err, e.replayState(ctx, rollback))
					}
				}
				return err
			}
			dirty = false
			record, states[group.ID] = updated, next
			queued += len(queuedRecord)
			if decision.Observation != nil {
				observed = append(observed, *decision.Observation)
			}
			return nil
		}()
		if e.GroupResult != nil {
			e.GroupResult(group.ID, now, groupErr)
		} else if !errors.Is(groupErr, errEgressSwitchApply) {
			unreported = errors.Join(unreported, groupErr)
		}
	}
	if dirty {
		if err := e.saveJournal(journal, record); err != nil {
			return nil, 0, err
		}
	}
	if e.Observe != nil {
		for _, observation := range observed {
			e.Observe(observation)
		}
	}
	return states, queued, unreported
}

// nextSequence returns this group's next record number, at least 1.
func (r egressSwitchJournal) nextSequence(groupID string) uint64 {
	if sequence := r.NextSequence[groupID]; sequence != 0 {
		return sequence
	}
	// Old journals can have queued or retired observations newer than the
	// group snapshot, for example after a recorded rollback.
	state, _ := r.stateOf(groupID)
	last := state.Sequence
	for _, entries := range [][]EgressSwitchQueued{r.Queue, r.DeadLetter} {
		for _, item := range entries {
			if item.GroupID == groupID {
				last = max(last, item.Sequence)
			}
		}
	}
	return last + 1
}

func (r *egressSwitchJournal) setNextSequence(groupID string, sequence uint64) {
	if r.NextSequence == nil {
		r.NextSequence = map[string]uint64{}
	}
	r.NextSequence[groupID] = sequence
}

// clone isolates a proposed write from the last journal snapshot.
func (r egressSwitchJournal) clone() egressSwitchJournal {
	r.States = slices.Clone(r.States)
	r.Queue = slices.Clone(r.Queue)
	r.NextSequence = maps.Clone(r.NextSequence)
	return r
}

func (e EgressSwitchEngine) saveJournal(journal *nodeJournal, record egressSwitchJournal) error {
	if e.writeJournal != nil {
		return e.writeJournal(journal, record)
	}
	return journal.writeRecord(egressSwitchJournalFile, maxEgressSwitchJournalBytes, record)
}

// putState replaces the group snapshot, removing any conflicting duplicate
// that might have been present in a damaged journal.
func (r *egressSwitchJournal) putState(groupID string, state domain.EgressSwitchState) {
	sameGroup := func(entry egressSwitchStateRecord) bool { return entry.GroupID == groupID }
	entry := egressSwitchStateRecord{EgressSwitchState: state}
	if index := slices.IndexFunc(r.States, sameGroup); index >= 0 {
		r.States[index] = entry
		tail := slices.DeleteFunc(r.States[index+1:], sameGroup)
		r.States = r.States[:index+1+len(tail)]
	} else {
		r.States = append(r.States, entry)
	}
}

// enqueue appends records, coalescing per group when the queue is full: the
// newest observation for a group replaces the group's older queued records and
// carries a gap marker, so a slow control plane never blocks switching and
// never grows the journal without bound.
func (e EgressSwitchEngine) enqueue(r *egressSwitchJournal, items []EgressSwitchQueued) error {
	r.Queue = append(r.Queue, items...)
	if len(r.Queue) <= MaxEgressSwitchQueue {
		return nil
	}
	for _, item := range items {
		if !item.Observation {
			continue
		}
		if err := e.coalesce(r, item.GroupID); err != nil {
			return err
		}
	}
	if extra := len(r.Queue) - MaxEgressSwitchQueue; extra > 0 {
		latest := make(map[string]int)
		for i, item := range r.Queue {
			if item.Observation {
				latest[item.GroupID] = i
			}
		}
		// Remove alerts and superseded observations before evicting any
		// group's latest snapshot. A queue consisting of distinct snapshots
		// can exceed the bound only when a new group adds an observation.
		kept := make([]EgressSwitchQueued, 0, MaxEgressSwitchQueue)
		missing := make(map[string]bool)
		for i, item := range r.Queue {
			if extra > 0 && (!item.Observation || latest[item.GroupID] != i) {
				if item.Observation {
					missing[item.GroupID] = true
				}
				extra--
				continue
			}
			if item.Observation && latest[item.GroupID] == i && missing[item.GroupID] {
				var err error
				item, err = e.markObservationGap(item)
				if err != nil {
					return err
				}
			}
			kept = append(kept, item)
		}
		r.Queue = kept[extra:]
	}
	return nil
}

// coalesce drops one group's older queued records, keeping its newest
// observation and marking it as a gap snapshot.
func (e EgressSwitchEngine) coalesce(r *egressSwitchJournal, groupID string) error {
	newest := slices.IndexFunc(r.Queue, func(item EgressSwitchQueued) bool {
		return item.GroupID == groupID && item.Observation
	})
	if newest < 0 {
		return nil
	}
	for index := newest + 1; index < len(r.Queue); index++ {
		if item := r.Queue[index]; item.GroupID == groupID && item.Observation {
			newest = index
		}
	}
	latest, err := e.markObservationGap(r.Queue[newest])
	if err != nil {
		return err
	}
	kept := make([]EgressSwitchQueued, 0, len(r.Queue))
	for index, item := range r.Queue {
		if index == newest {
			kept = append(kept, latest)
		} else if item.GroupID != groupID || !item.Observation {
			kept = append(kept, item)
		}
	}
	r.Queue = kept
	return nil
}

func (e EgressSwitchEngine) markObservationGap(item EgressSwitchQueued) (EgressSwitchQueued, error) {
	var signed domain.SignedEgressSwitchObservation
	if err := json.Unmarshal(item.Raw, &signed); err != nil {
		return EgressSwitchQueued{}, err
	}
	signed.Observation.Gap = true
	raw, err := e.encodeObservation(signed.Observation)
	item.Raw = raw
	return item, err
}

func (e EgressSwitchEngine) encodeObservation(observation domain.EgressSwitchObservation) ([]byte, error) {
	signed, err := domain.SignEgressSwitchObservation(observation, e.Key)
	if err != nil {
		return nil, err
	}
	return json.Marshal(signed)
}

func (e EgressSwitchEngine) encodeAlert(alert domain.EgressSwitchAlert) (EgressSwitchQueued, error) {
	signed, err := domain.SignEgressSwitchAlert(alert, e.Key)
	if err != nil {
		return EgressSwitchQueued{}, fmt.Errorf("sign egress switch alert: %w", err)
	}
	raw, err := json.Marshal(signed)
	if err != nil {
		return EgressSwitchQueued{}, fmt.Errorf("encode signed egress switch alert: %w", err)
	}
	return EgressSwitchQueued{GroupID: alert.GroupID, PlanHash: alert.PlanHash, Sequence: alert.Sequence, Raw: raw}, nil
}

// enqueueRevert records that a group's change was rolled back because the
// dataplane refused it, so the control plane sees the state that actually holds.
func (e EgressSwitchEngine) enqueueRevert(r *egressSwitchJournal, group domain.LinuxSelectorGroup,
	previous domain.EgressSwitchState, attempted domain.EgressSwitchObservation,
) error {
	sequence := r.nextSequence(group.ID)
	observation := attempted
	observation.Sequence, observation.Reason = sequence, "apply-failed"
	observation.FromPosition, observation.FromEgressID, observation.FromBlocked =
		attempted.ToPosition, attempted.ToEgressID, attempted.Blocked
	observation.ToPosition, observation.ToEgressID, observation.Blocked = 0, "", previous.Blocked
	evidence := attempted.Evidence
	observation.Evidence = domain.EgressSwitchEvidence{
		FromPhase: evidence.ToPhase, FromObservedAt: evidence.ToObservedAt, FromFailure: evidence.ToFailure,
		ToPhase: evidence.FromPhase, ToObservedAt: evidence.FromObservedAt, ToFailure: evidence.FromFailure,
	}
	if !previous.Blocked {
		candidate, ok := group.CandidateOf(previous.Position)
		if !ok {
			return ErrEgressSwitchState
		}
		observation.ToPosition, observation.ToEgressID = previous.Position, candidate.EgressID
	}
	raw, err := e.encodeObservation(observation)
	if err != nil {
		return err
	}
	if err := e.enqueue(r, []EgressSwitchQueued{{GroupID: group.ID, PlanHash: attempted.PlanHash,
		Sequence: sequence, Observation: true, Raw: raw}}); err != nil {
		return err
	}
	r.setNextSequence(group.ID, sequence+1)
	return nil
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

func (d NFTSwitchDataplane) Read(ctx context.Context, groupID string) (domain.SelectorPosition, bool, error) {
	return linuxnft.ReadSelector(ctx, d.NFTPath, d.Program, groupID)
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
			states[state.GroupID] = state.EgressSwitchState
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
		if matchesSwitchState(state, position, present) {
			continue
		}
		state.PlanHash, state.GroupID = planHash, group.ID
		signed, err := e.signDrift(state, position, present, now)
		if err != nil {
			return nil, err
		}
		conflicts = append(conflicts, signed)
	}
	return conflicts, nil
}

func (e EgressSwitchEngine) signDrift(state domain.EgressSwitchState, position domain.SelectorPosition, present bool, now time.Time) (domain.SignedEgressSwitchConflict, error) {
	conflict := domain.EgressSwitchConflict{SchemaVersion: domain.EgressSwitchConflictVersion,
		TenantID: e.TenantID, NodeID: e.NodeID, NamespaceID: e.NamespaceID, PlanHash: state.PlanHash, GroupID: state.GroupID,
		ObservedAt: now.UTC().Format(time.RFC3339Nano), ExpectedPosition: state.Position, ExpectedBlocked: state.Blocked,
		ObservedBlocked: !present,
		NativeDigest:    egressSwitchDriftDigest(state.PlanHash, state.GroupID, state.Position, position, present, state.Blocked)}
	if present {
		conflict.ObservedPosition = position
	}
	return domain.SignEgressSwitchConflict(conflict, e.Key)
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
// plan. The watch evaluates their validity window on each decision round.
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
	for group, directive := range record.Directives {
		if group != directive.GroupID || directive.PlanHash != planHash || directive.RecoveryScope() != e.Scope() || !directive.Valid() {
			continue
		}
		directives[group] = directive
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
	return e.ApplyEgressSwitchDirectiveTrusted(ctx, planHash, signed, []domain.NodeRecoverySigner{signer}, now, groups)
}

// EgressSwitchStaleError reports a directive refused because the node already
// accepted an equal or higher version for the group. Accepted is that version,
// which the issuer needs to number its next directive. It satisfies
// errors.Is(err, ErrEgressSwitchDirective).
type EgressSwitchStaleError struct {
	GroupID  string
	Accepted uint64
}

func (e *EgressSwitchStaleError) Error() string {
	return "egress switch directive does not advance past the accepted version"
}

func (e *EgressSwitchStaleError) Is(target error) bool { return target == ErrEgressSwitchDirective }

// ApplyEgressSwitchDirectiveTrusted is ApplyEgressSwitchDirective for a trust
// set: the directive may be signed by any one of the control-plane authority
// keys (one per site) and a key outside the set is refused. The node, not the
// issuer, is the serialization point: only a version strictly higher than the
// highest one already accepted for the group is taken, so two sites issuing the
// same version cannot both apply.
func (e EgressSwitchEngine) ApplyEgressSwitchDirectiveTrusted(ctx context.Context, planHash string,
	signed domain.SignedEgressSwitchGroupDirective, signers []domain.NodeRecoverySigner, now time.Time,
	groups map[string]bool,
) (map[string]domain.EgressSwitchGroupDirective, error) {
	if ctx == nil || planHash == "" || now.IsZero() || e.JournalDirectory == "" {
		return nil, ErrEgressSwitchDirective
	}
	directive := signed.Directive
	trusted := false
	for _, signer := range signers {
		if signer.Scope == e.Scope() && signed.Verify(signer) == nil {
			trusted = true
			break
		}
	}
	if !trusted || directive.PlanHash != planHash ||
		directive.RecoveryScope() != e.Scope() ||
		!directive.ValidAt(now) || !groups[directive.GroupID] {
		return nil, ErrEgressSwitchDirective
	}
	journal, err := e.openJournal(ctx)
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
		if reflect.DeepEqual(directive, previous) {
			return record.Directives, nil
		}
		return nil, &EgressSwitchStaleError{GroupID: directive.GroupID, Accepted: previous.Version}
	}
	record.Directives[directive.GroupID] = directive
	if err := journal.writeRecord(egressSwitchDirectiveFile, maxEgressSwitchDirectiveBytes, record); err != nil {
		return nil, err
	}
	return record.Directives, nil
}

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
	"slices"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/egressswitch"
	"switchyard/internal/platform/linuxnft"
)

// MaxEgressSwitchQueue bounds the durable local report queue. When it is full
// the node refuses new records instead of dropping evidence, so an operator
// notices the backlog rather than silently losing switch history.
const MaxEgressSwitchQueue = 256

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

// egressSwitchApply is one recorded selector change. It is persisted before the
// dataplane is touched, so a restart replays it instead of guessing.
type egressSwitchApply struct {
	GroupID    string                  `json:"groupId"`
	Action     egressswitch.Action     `json:"action"`
	Previous   domain.SelectorPosition `json:"previous"`
	Position   domain.SelectorPosition `json:"position"`
	WasBlocked bool                    `json:"wasBlocked,omitempty"`
}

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
	// Pending marks a round whose selector changes were recorded before they
	// were applied. PendingApplies names exactly what to replay after a
	// restart, so a decision that may or may not have reached the dataplane is
	// not lost.
	Pending        bool                `json:"pending,omitempty"`
	PendingApplies []egressSwitchApply `json:"pendingApplies,omitempty"`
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

// Resume replays a round that was pre-written but not confirmed before the
// process stopped. Every dataplane operation is idempotent, so replaying one
// that already landed is harmless and one that did not is repaired. Load never
// touches the dataplane: reconciliation is an explicit step.
func (e EgressSwitchEngine) Resume(ctx context.Context, planHash string) (int, error) {
	if ctx == nil || e.JournalDirectory == "" || planHash == "" {
		return 0, ErrEgressSwitchState
	}
	journal, err := openNodeJournal(e.JournalDirectory)
	if err != nil {
		return 0, err
	}
	defer journal.close()
	record, found, err := readEgressSwitchRecord(journal, planHash)
	if err != nil || !found || !record.Pending {
		return 0, err
	}
	replayed := 0
	for _, change := range record.PendingApplies {
		if err := e.replay(ctx, change); err != nil {
			return replayed, err
		}
		replayed++
	}
	record.Pending = false
	record.PendingApplies = nil
	if err := journal.writeRecord(egressSwitchJournalFile, maxEgressSwitchJournalBytes, record); err != nil {
		return replayed, err
	}
	return replayed, nil
}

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
	states, _, err := readEgressSwitchJournal(journal, planHash)
	if err != nil {
		return nil, 0, err
	}
	record, found, err := readEgressSwitchRecord(journal, planHash)
	if err != nil {
		return nil, 0, err
	}
	if !found {
		record = egressSwitchJournal{SchemaVersion: egressSwitchJournalSchema, PlanHash: planHash}
	}
	// A new plan invalidates every earlier position: each group restarts at the
	// plan's own initial candidate and its pin, cap history and cooldown start
	// fresh. Already queued evidence is kept so it is still reported.
	if record.PlanHash != planHash {
		states = map[string]domain.EgressSwitchState{}
		record.States = nil
		record.PlanHash = planHash
	}
	type planned struct {
		group    domain.LinuxSelectorGroup
		previous domain.EgressSwitchState
		decision egressswitch.Decision
	}
	// Plan every group before touching the dataplane. The capacity check and
	// the pre-write happen first, so a full queue or an unwritable journal
	// cannot leave a selector moved with no durable record of it.
	plans := make([]planned, 0, len(program.Selectors))
	queued := 0
	for _, group := range program.Selectors {
		// A group with one candidate has no alternative, so it is not
		// orchestrated at all. Treating it as an error would stop switching
		// for every other group on the node.
		if !egressswitch.Switchable(len(group.Candidates)) {
			continue
		}
		directive, ok := directives[group.ID]
		if !ok {
			directive = domain.DefaultEgressSwitchDirective()
		}
		if !directive.Valid() {
			return nil, 0, ErrEgressSwitchState
		}
		input := egressswitch.Input{TenantID: e.TenantID, NodeID: e.NodeID, NamespaceID: e.NamespaceID,
			PlanHash: planHash, GroupID: group.ID, Directive: directive, State: states[group.ID],
			Candidates: egressCandidates(group, health, now), Now: now, Initial: group.Initial}
		if pin, ok := pins[group.ID]; ok {
			// A pin outside this version's approved set is refused, but that
			// must not stop the node: the group runs under its directive and
			// the rejection is reported by the caller.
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
		// Every round's resulting state must still describe this plan, or the
		// node would persist a position the control plane cannot map back.
		if !decision.NewState.ValidFor(planHash, len(group.Candidates)) || !egressswitch.Switchable(len(group.Candidates)) {
			return nil, 0, errors.Join(ErrEgressSwitchState, domain.ErrEgressSwitch)
		}
		plans = append(plans, planned{group: group, previous: states[group.ID], decision: decision})
		queued += len(decision.Alerts)
		if decision.Observation != nil {
			queued++
		}
	}
	if len(record.Queue)+queued > MaxEgressSwitchQueue {
		return nil, 0, ErrEgressSwitchQueue
	}
	record.PendingApplies = record.PendingApplies[:0]
	for _, item := range plans {
		if item.decision.Action == egressswitch.ActionNone {
			continue
		}
		record.PendingApplies = append(record.PendingApplies, egressSwitchApply{GroupID: item.group.ID,
			Action: item.decision.Action, Previous: item.previous.Position, Position: item.decision.Position,
			WasBlocked: item.previous.Blocked})
	}
	// Pre-write: the states now say what the dataplane is about to hold, and
	// the journal is marked pending so a restart re-applies rather than
	// forgets a change that may already have reached the dataplane.
	for _, item := range plans {
		states[item.group.ID] = item.decision.NewState
	}
	record.States = record.States[:0]
	for _, group := range program.Selectors {
		if state, ok := states[group.ID]; ok {
			record.States = append(record.States, state)
		}
	}
	record.Pending = true
	if err := journal.writeRecord(egressSwitchJournalFile, maxEgressSwitchJournalBytes, record); err != nil {
		return nil, 0, err
	}
	// Apply, then record the outcome. A group that fails keeps its previous
	// state and contributes no record, so a later round retries it.
	failed := false
	// Metrics are published only after the journal holds the outcome, so a
	// counter can never claim a switch the node did not persist.
	var observed []domain.EgressSwitchObservation
	for _, item := range plans {
		if err := e.apply(ctx, item.group, item.previous, item.decision); err != nil {
			states[item.group.ID] = item.previous
			failed = true
			continue
		}
		if item.decision.Observation != nil {
			signed, err := domain.SignEgressSwitchObservation(*item.decision.Observation, e.Key)
			if err != nil {
				states[item.group.ID] = item.previous
				failed = true
				continue
			}
			raw, err := json.Marshal(signed)
			if err != nil {
				states[item.group.ID] = item.previous
				failed = true
				continue
			}
			record.Queue = append(record.Queue, EgressSwitchQueued{GroupID: item.group.ID, PlanHash: planHash,
				Sequence: item.decision.Observation.Sequence, Observation: true, Raw: raw})
			observed = append(observed, *item.decision.Observation)
		}
		for _, alert := range item.decision.Alerts {
			signed, err := domain.SignEgressSwitchAlert(alert, e.Key)
			if err != nil {
				continue
			}
			raw, err := json.Marshal(signed)
			if err != nil {
				continue
			}
			record.Queue = append(record.Queue, EgressSwitchQueued{GroupID: item.group.ID, PlanHash: planHash,
				Sequence: alert.Sequence, Observation: false, Raw: raw})
		}
	}
	// A change that landed is confirmed and leaves the pending set; a change
	// that failed is rolled back and stays pending, so the next start replays
	// exactly what the dataplane did not take.
	record.PendingApplies = slices.DeleteFunc(record.PendingApplies, func(change egressSwitchApply) bool {
		return states[change.GroupID].Position == change.Position && states[change.GroupID].Blocked == (change.Action == egressswitch.ActionBlock)
	})
	record.Pending = len(record.PendingApplies) != 0
	record.States = record.States[:0]
	for _, group := range program.Selectors {
		if state, ok := states[group.ID]; ok {
			record.States = append(record.States, state)
		}
	}
	if err := journal.writeRecord(egressSwitchJournalFile, maxEgressSwitchJournalBytes, record); err != nil {
		return nil, 0, err
	}
	if failed {
		return nil, 0, ErrEgressSwitchState
	}
	if e.Observe != nil {
		for _, observation := range observed {
			e.Observe(observation)
		}
	}
	return states, queued, nil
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
		if len(record.DeadLetter) > MaxEgressSwitchQueue {
			record.DeadLetter = record.DeadLetter[len(record.DeadLetter)-MaxEgressSwitchQueue:]
		}
	}
	return journal.writeRecord(egressSwitchJournalFile, maxEgressSwitchJournalBytes, record)
}

func (e EgressSwitchEngine) apply(ctx context.Context, group domain.LinuxSelectorGroup, previous domain.EgressSwitchState,
	decision egressswitch.Decision,
) error {
	return e.replay(ctx, egressSwitchApply{GroupID: group.ID, Action: decision.Action,
		Previous: previous.Position, Position: decision.Position, WasBlocked: previous.Blocked})
}

// replay re-applies one recorded selector change. The dataplane operations are
// idempotent, so replaying a change that already landed is harmless.
func (e EgressSwitchEngine) replay(ctx context.Context, change egressSwitchApply) error {
	switch change.Action {
	case egressswitch.ActionNone:
		return nil
	case egressswitch.ActionSwitch:
		if change.WasBlocked {
			return e.Dataplane.Restore(ctx, change.GroupID, change.Position)
		}
		return e.Dataplane.Select(ctx, change.GroupID, change.Position)
	case egressswitch.ActionBlock:
		return e.Dataplane.Block(ctx, change.GroupID)
	default:
		return ErrEgressSwitchState
	}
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
		len(record.DeadLetter) > MaxEgressSwitchQueue {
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
// plan keyed by group. Directives from another plan are dropped.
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
		if group == directive.GroupID && directive.PlanHash == planHash && directive.Valid() {
			directives[group] = directive
		}
	}
	return directives, nil
}

// ApplyEgressSwitchDirective verifies one signed operator command, persists it
// for this plan, and returns the directives now in force. The signature and the
// plan version are both required: a directive for another plan or an unsigned
// one is refused and the persisted set is left unchanged.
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
	record.Directives[directive.GroupID] = directive
	if err := journal.writeRecord(egressSwitchDirectiveFile, maxEgressSwitchDirectiveBytes, record); err != nil {
		return nil, err
	}
	return record.Directives, nil
}

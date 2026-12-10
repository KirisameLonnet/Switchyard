//go:build linux

package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	ErrEgressSwitchQueue = errors.New("node egress switch report queue is full")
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

// Load returns the persisted states of the current plan keyed by group, the
// pending signed queue, and whether the journal existed at all. States from
// another plan are dropped: a new release invalidates every position and pin.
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
	queued := 0
	for _, group := range program.Selectors {
		directive, ok := directives[group.ID]
		if !ok {
			directive = domain.DefaultEgressSwitchDirective()
		}
		if !directive.Valid() {
			return nil, 0, ErrEgressSwitchState
		}
		input := egressswitch.Input{TenantID: e.TenantID, NodeID: e.NodeID, NamespaceID: e.NamespaceID,
			PlanHash: planHash, GroupID: group.ID, Directive: directive, State: states[group.ID],
			Candidates: egressCandidates(group, health, now), Now: now}
		if pin, ok := pins[group.ID]; ok {
			input.Pin = &pin
		}
		decision, err := egressswitch.Decide(input)
		if err != nil {
			return nil, 0, errors.Join(ErrEgressSwitchState, err)
		}
		if err := e.apply(ctx, group, states[group.ID], decision); err != nil {
			return nil, 0, err
		}
		states[group.ID] = decision.NewState
		if decision.Observation != nil {
			if e.Observe != nil {
				e.Observe(*decision.Observation)
			}
			signed, err := domain.SignEgressSwitchObservation(*decision.Observation, e.Key)
			if err != nil {
				return nil, 0, ErrEgressSwitchState
			}
			raw, err := json.Marshal(signed)
			if err != nil {
				return nil, 0, ErrEgressSwitchState
			}
			record.Queue = append(record.Queue, EgressSwitchQueued{GroupID: group.ID, PlanHash: planHash,
				Sequence: decision.Observation.Sequence, Observation: true, Raw: raw})
			queued++
		}
		for _, alert := range decision.Alerts {
			signed, err := domain.SignEgressSwitchAlert(alert, e.Key)
			if err != nil {
				return nil, 0, ErrEgressSwitchState
			}
			raw, err := json.Marshal(signed)
			if err != nil {
				return nil, 0, ErrEgressSwitchState
			}
			record.Queue = append(record.Queue, EgressSwitchQueued{GroupID: group.ID, PlanHash: planHash,
				Sequence: alert.Sequence, Observation: false, Raw: raw})
			queued++
		}
	}
	if len(record.Queue) > MaxEgressSwitchQueue {
		return nil, 0, ErrEgressSwitchQueue
	}
	record.States = record.States[:0]
	for _, group := range program.Selectors {
		if state, ok := states[group.ID]; ok {
			record.States = append(record.States, state)
		}
	}
	if err := journal.writeRecord(egressSwitchJournalFile, maxEgressSwitchJournalBytes, record); err != nil {
		return nil, 0, err
	}
	return states, queued, nil
}

// Apply delivers queued records in order. Each successful delivery is removed
// from the durable queue before the next attempt, so a crash cannot duplicate a
// record that was acknowledged.
func (e EgressSwitchEngine) Deliver(ctx context.Context, planHash string, send func(context.Context, EgressSwitchQueued) error) (int, error) {
	if ctx == nil || planHash == "" || send == nil {
		return 0, ErrEgressSwitchState
	}
	journal, err := openNodeJournal(e.JournalDirectory)
	if err != nil {
		return 0, err
	}
	defer journal.close()
	record, found, err := readEgressSwitchRecord(journal, planHash)
	if err != nil || !found {
		return 0, errors.Join(ErrEgressSwitchState, err)
	}
	delivered := 0
	for len(record.Queue) != 0 {
		next := record.Queue[0]
		if err := send(ctx, next); err != nil {
			if delivered != 0 {
				_ = journal.writeRecord(egressSwitchJournalFile, maxEgressSwitchJournalBytes, record)
			}
			return delivered, err
		}
		record.Queue = record.Queue[1:]
		delivered++
		if err := journal.writeRecord(egressSwitchJournalFile, maxEgressSwitchJournalBytes, record); err != nil {
			return delivered, err
		}
	}
	return delivered, nil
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
		len(record.States) > maxEgressSwitchGroups || len(record.Queue) > MaxEgressSwitchQueue {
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

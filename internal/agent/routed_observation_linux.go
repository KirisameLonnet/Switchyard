//go:build linux

package agent

import (
	"context"
	"errors"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

const routedConflictFile = "routed-conflict.json"
const routedConflictSchema = "switchyard.node-routed-conflict.v1"

var ErrRoutedConflict = errors.New("node routed ownership conflict requires exact reconciliation")

type RoutedObservationState string

const (
	RoutedNotObserved         RoutedObservationState = "unconfirmed"
	RoutedObserved            RoutedObservationState = "observed"
	RoutedObservationUnknown  RoutedObservationState = "observation-unavailable"
	RoutedPathChanged         RoutedObservationState = "path-changed"
	RoutedOwnershipConflicted RoutedObservationState = "conflicted"
	RoutedDependencyHeld      RoutedObservationState = "dependency-held"
)

type RoutedLocalObservation struct {
	State          RoutedObservationState `json:"state"`
	OperationID    string                 `json:"operationId,omitempty"`
	TargetRevision uint64                 `json:"targetRevision,omitempty"`
	Reason         string                 `json:"reason,omitempty"`
	ConflictDigest string                 `json:"-"`
}

type routedConflictRecord struct {
	Schema     string                        `json:"schemaVersion"`
	Checkpoint string                        `json:"checkpointSha256"`
	Result     RoutedLocalObservation        `json:"observation"`
	Observed   linuxnft.RoutedNFTObservation `json:"native"`
}

func readRoutedConflict(journal *nodeJournal) (*routedConflictRecord, error) {
	var conflict routedConflictRecord
	found, err := journal.readRecord(routedConflictFile, maxJournalBytes, &conflict)
	if err != nil || !found {
		return nil, err
	}
	if conflict.Schema != routedConflictSchema || !validJournalDigest(conflict.Checkpoint) || conflict.Result.State != RoutedOwnershipConflicted ||
		conflict.Result.OperationID == "" || conflict.Result.TargetRevision == 0 || !domain.ValidRoutedConflictReason(conflict.Result.Reason) ||
		conflict.Observed.Generation == 0 {
		return nil, ErrRoutedState
	}
	return &conflict, nil
}

// ObserveRouted checks the last confirmed local program independently of
// the current controller. An in-progress transaction has its own recovery
// checks and is never mistaken for external edits to a confirmed program.
func (e RoutedExecutor) ObserveRouted(ctx context.Context) (RoutedLocalObservation, error) {
	if ctx == nil {
		return RoutedLocalObservation{}, ErrRoutedState
	}
	journal, err := openNodeJournal(e.JournalDirectory)
	if err != nil {
		return RoutedLocalObservation{}, err
	}
	defer journal.close()
	current, complete, err := e.routedObservationCheckpoint(journal)
	if err != nil {
		return RoutedLocalObservation{}, err
	}
	conflict, err := readRoutedConflict(journal)
	if err != nil {
		return RoutedLocalObservation{}, err
	}
	if !complete {
		if conflict != nil {
			return RoutedLocalObservation{}, ErrRoutedState
		}
		return RoutedLocalObservation{State: RoutedNotObserved}, nil
	}
	if conflict != nil {
		if !conflict.matches(current) {
			return RoutedLocalObservation{}, ErrRoutedState
		}
		return conflict.report()
	}
	if current.DependencyHold != nil {
		return e.observeRoutedDependencyHold(ctx, current)
	}
	result, native := e.observeConfirmedRouted(ctx, current)
	if result.State == RoutedOwnershipConflicted {
		recordExternalConflict()
		digest, err := routedDigest(current)
		if err != nil {
			return RoutedLocalObservation{}, ErrRoutedState
		}
		conflict := routedConflictRecord{Schema: routedConflictSchema, Checkpoint: digest, Result: result, Observed: native}
		if err := journal.writeRecord(routedConflictFile, maxJournalBytes, conflict); err != nil {
			return RoutedLocalObservation{}, err
		}
		return conflict.report()
	}
	return result, nil
}

func (r routedConflictRecord) report() (RoutedLocalObservation, error) {
	result := r.Result
	digest, err := routedDigest(r)
	result.ConflictDigest = digest
	return result, err
}

// ResumeRouted removes a durable conflict only after readback proves that
// the same program, native chain ownership and path are all restored.
func (e RoutedExecutor) ResumeRouted(ctx context.Context) (RoutedLocalObservation, error) {
	if ctx == nil {
		return RoutedLocalObservation{}, ErrRoutedState
	}
	journal, err := openNodeJournal(e.JournalDirectory)
	if err != nil {
		return RoutedLocalObservation{}, err
	}
	defer journal.close()
	current, complete, err := e.routedObservationCheckpoint(journal)
	if err != nil || !complete || current.DependencyHold != nil {
		return RoutedLocalObservation{}, ErrRoutedState
	}
	conflict, err := readRoutedConflict(journal)
	if err != nil || conflict != nil && !conflict.matches(current) {
		return RoutedLocalObservation{}, ErrRoutedState
	}
	result, native := e.observeConfirmedRouted(ctx, current)
	if result.State != RoutedObserved || linuxnft.ConfirmRoutedGeneration(ctx, e.Leases, native.Generation) != nil {
		return RoutedLocalObservation{}, ErrRoutedConflict
	}
	if conflict != nil && (unix.Unlinkat(journal.dir, routedConflictFile, 0) != nil || unix.Fsync(journal.dir) != nil) {
		return RoutedLocalObservation{}, ErrRoutedState
	}
	return result, nil
}

func (read routedConflictRecord) matches(current routedJournalRecord) bool {
	digest, err := routedDigest(current)
	return err == nil && digest == read.Checkpoint && current.Permit.OperationID == read.Result.OperationID &&
		current.Permit.TargetRevision == read.Result.TargetRevision
}

func (e RoutedExecutor) routedObservationCheckpoint(journal *nodeJournal) (routedJournalRecord, bool, error) {
	var current routedJournalRecord
	found, err := journal.readRecord(routedJournalFile, maxRoutedJournalBytes, &current)
	if err != nil || !found {
		return current, false, err
	}
	binding, err := routedDigest(e)
	if err != nil || !current.valid() || current.BindingDigest != binding {
		return current, false, ErrRoutedState
	}
	if current.ClassifierDigest == "" {
		return current, false, nil
	}
	var transition routedTransitionRecord
	found, err = journal.readRecord(routedTransitionFile, maxRoutedJournalBytes, &transition)
	if err != nil || found && !transition.valid() {
		return current, false, ErrRoutedState
	}
	return current, !found || finishedRoutedTransition(transition, current), nil
}

func (e RoutedExecutor) observeConfirmedRouted(ctx context.Context, current routedJournalRecord) (RoutedLocalObservation, linuxnft.RoutedNFTObservation) {
	result := RoutedLocalObservation{State: RoutedObservationUnknown, OperationID: current.Permit.OperationID, TargetRevision: current.Permit.TargetRevision}
	if current.Program == nil {
		result.Reason = "missing-confirmed-program"
		return result, linuxnft.RoutedNFTObservation{}
	}
	native, err := linuxnft.ObserveRouted(ctx, e.NFTPath, current.Permit.TenantID, e.Leases, *current.Program)
	switch {
	case native.AttachmentConflict != "":
		result.State, result.Reason = RoutedOwnershipConflicted, domain.RoutedConflictAttachment
	case err != nil:
		result.Reason = "nftables-readback-unavailable"
	case !native.Prerouting.Installed || !native.Forwarding.Installed ||
		native.Prerouting.Digest != current.ClassifierDigest || native.Forwarding.Digest != current.GuardDigest:
		result.State, result.Reason = RoutedOwnershipConflicted, domain.RoutedConflictOwnedChain
	default:
		digest, err := e.observeRoutedPaths(ctx, *current.Program, native.Generation)
		switch {
		case err != nil:
			result.Reason = "path-readback-unavailable"
		case digest != current.RouteDigest:
			result.State, result.Reason = RoutedPathChanged, "path-digest-changed"
		default:
			result.State = RoutedObserved
		}
	}
	return result, native
}

//go:build linux

package agent

import (
	"context"
	"errors"
	"reflect"
	"time"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

type routedDependencyHold struct {
	ProofDigest    string                   `json:"proofSha256"`
	GuardAttempt   uint32                   `json:"guardAttemptGeneration"`
	GuardDigest    string                   `json:"guardDigest,omitempty"`
	RestoreAttempt uint32                   `json:"restoreAttemptGeneration,omitempty"`
	RestorePermit  *domain.RoutedPlanPermit `json:"restorePermit,omitempty"`
}

func (h routedDependencyHold) valid(installed domain.RoutedPlanPermit) bool {
	if !validJournalDigest(h.ProofDigest) || h.GuardAttempt == 0 || h.GuardDigest != "" && !validJournalDigest(h.GuardDigest) {
		return false
	}
	if h.RestorePermit == nil {
		return h.RestoreAttempt == 0
	}
	return h.GuardDigest != "" && h.RestoreAttempt != 0 && h.RestorePermit.NodeFence > installed.NodeFence &&
		installed.MatchesRenewal(*h.RestorePermit)
}

// HoldRoutedDependency replaces only the owned forwarding guard with the
// installed program's managed-source drops. The callback must prove a signed
// conflict for the installed assignment under a live independent authority.
func (e RoutedExecutor) HoldRoutedDependency(ctx context.Context, proof func(context.Context, domain.RoutedPlanPermit) (string, error)) error {
	if ctx == nil || proof == nil {
		return ErrRoutedState
	}
	journal, err := openNodeJournal(e.JournalDirectory)
	if err != nil {
		return err
	}
	defer journal.close()
	record, confirmed, err := e.routedObservationCheckpoint(journal)
	if err != nil || !confirmed || record.Program == nil || len(record.Program.Routes) == 0 {
		return err
	}
	if owned, err := readRoutedConflict(journal); err != nil || owned != nil {
		return err
	}
	hold := record.DependencyHold
	if hold != nil && hold.GuardDigest != "" {
		return nil
	}
	if hold == nil {
		digest, err := proof(ctx, record.Permit)
		if err != nil || digest == "" {
			return err
		}
		hold = &routedDependencyHold{ProofDigest: digest}
	}
	program := dependencyHoldProgram(record)
	native, err := linuxnft.ObserveRouted(ctx, e.NFTPath, record.Permit.TenantID, e.Leases, program)
	if err != nil || native.Prerouting.Digest != record.ClassifierDigest {
		return errors.Join(ErrRoutedState, err)
	}
	if native.Forwarding.Installed && native.Forwarding.Digest != record.GuardDigest && hold.GuardAttempt != 0 {
		hold.GuardDigest = native.Forwarding.Digest
		return record.save(journal)
	}
	if native.Forwarding.Digest != record.GuardDigest {
		return ErrRoutedState
	}
	digest, err := proof(ctx, record.Permit)
	if err != nil {
		return err
	}
	if digest == "" {
		if record.DependencyHold != nil {
			record.DependencyHold = nil
			return record.save(journal)
		}
		return nil
	}
	if err := removeCompletedRoutedTransition(journal); err != nil {
		return err
	}
	hold.ProofDigest, hold.GuardAttempt = digest, native.Generation
	record.DependencyHold = hold
	if err := record.save(journal); err != nil {
		return err
	}
	if currentProof, err := proof(ctx, record.Permit); err != nil || currentProof != digest {
		return errors.Join(ErrRoutedAuthorization, err)
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return ErrRoutedAuthorization
	}
	held, err := linuxnft.ActivateRoutedForwarding(ctx, e.NFTPath, record.Permit.TenantID, e.Leases, program, native, deadline)
	if err != nil {
		return errors.Join(ErrRoutedState, err)
	}
	hold.GuardDigest = held.Forwarding.Digest
	return record.save(journal)
}

func dependencyHoldProgram(record routedJournalRecord) domain.LinuxRoutedProgram {
	program := *record.Program
	program.Prerouting.BaseDigest = record.ClassifierDigest
	program.Forwarding.BaseDigest = record.GuardDigest
	program.Routes, program.UnavailableEgresses, program.Selectors = nil, nil, nil
	return program
}

// heldTransitionBase establishes the physical starting point independently
// of the signed receipt baseline. After a saved restore attempt, the native
// chain may contain either the exact held rules or the prior program.
func (e RoutedExecutor) heldTransitionBase(ctx context.Context, record routedJournalRecord, before linuxnft.RoutedNFTObservation) (string, error) {
	hold := record.DependencyHold
	if hold.GuardDigest == "" {
		return "", ErrRoutedState
	}
	if hold.GuardDigest == before.Forwarding.Digest {
		return hold.GuardDigest, nil
	}
	if hold.RestoreAttempt == 0 {
		return "", ErrRoutedState
	}
	previous, err := linuxnft.ObserveRouted(ctx, e.NFTPath, record.Permit.TenantID, e.Leases, *record.Program)
	if err != nil || !previous.Prerouting.Installed || !previous.Forwarding.Installed ||
		previous.Generation != before.Generation || previous.Prerouting.Digest != before.Prerouting.Digest ||
		previous.Forwarding.Digest != before.Forwarding.Digest {
		return "", errors.Join(ErrRoutedState, err)
	}
	return previous.Forwarding.Digest, nil
}

func (e RoutedExecutor) observeRoutedDependencyHold(ctx context.Context, record routedJournalRecord) (RoutedLocalObservation, error) {
	result := RoutedLocalObservation{State: RoutedObservationUnknown, OperationID: record.Permit.OperationID,
		TargetRevision: record.Permit.TargetRevision, Reason: "dependency-guard-readback-unavailable"}
	hold := record.DependencyHold
	if hold.GuardDigest == "" {
		return result, nil
	}
	native, err := linuxnft.ObserveRouted(ctx, e.NFTPath, record.Permit.TenantID, e.Leases, dependencyHoldProgram(record))
	if err != nil || !native.Forwarding.Installed || native.Forwarding.Digest != hold.GuardDigest || native.Prerouting.Digest != record.ClassifierDigest {
		return result, nil
	}
	digest, err := routedDigest([3]string{record.Permit.OperationID, hold.ProofDigest, hold.GuardDigest})
	result.State, result.Reason, result.ConflictDigest = RoutedDependencyHeld, domain.RoutedConflictDependency, digest
	return result, err
}

// A completed transition's proven end state is already in the checkpoint.
// Removing that recovery record prevents a same-version guard restore from
// being confused with its earlier transition's nftables handles.
func removeCompletedRoutedTransition(journal *nodeJournal) error {
	if err := unix.Unlinkat(journal.dir, routedTransitionFile, 0); errors.Is(err, unix.ENOENT) {
		return nil
	} else if err != nil {
		return ErrRoutedState
	}
	if unix.Fsync(journal.dir) != nil {
		return ErrRoutedState
	}
	return nil
}

func (e RoutedExecutor) restoreRoutedDependency(ctx context.Context, journal *nodeJournal, record routedJournalRecord,
	target RoutedAssignment, verify func() error, expiry time.Time,
) (RoutedReceipt, error) {
	var empty RoutedReceipt
	hold, permit := record.DependencyHold, target.Permit
	if hold.GuardDigest == "" || permit.NodeFence <= record.Permit.NodeFence || !record.Permit.MatchesRenewal(permit) ||
		!reflect.DeepEqual(*record.Program, target.Program) || hold.RestorePermit != nil && !hold.RestorePermit.MatchesRenewal(permit) {
		return empty, ErrRoutedAuthorization
	}
	native, routes, err := e.observe(ctx, target)
	if err != nil || !native.Prerouting.Installed || native.Prerouting.Digest != record.ClassifierDigest || routes != record.RouteDigest {
		return empty, errors.Join(ErrRoutedState, err)
	}
	switch {
	case native.Forwarding.Digest == hold.GuardDigest:
		hold.RestoreAttempt, hold.RestorePermit = native.Generation, &permit
		if err := record.save(journal); err != nil {
			return empty, err
		}
		if err := verify(); err != nil {
			return empty, err
		}
		program := target.Program
		program.Prerouting.BaseDigest, program.Forwarding.BaseDigest = record.ClassifierDigest, hold.GuardDigest
		if _, err := linuxnft.ActivateRoutedForwarding(ctx, e.NFTPath, permit.TenantID, e.Leases, program, native, expiry); err != nil {
			return empty, errors.Join(ErrRoutedState, err)
		}
	case !native.Forwarding.Installed || hold.RestoreAttempt == 0:
		return empty, ErrRoutedState
	}
	final, routes, err := e.observe(ctx, target)
	if err != nil || !final.Forwarding.Installed || final.Prerouting != native.Prerouting || routes != record.RouteDigest {
		return empty, errors.Join(ErrRoutedState, err)
	}
	if err := verify(); err != nil {
		return empty, err
	}
	if err := linuxnft.ConfirmRoutedGeneration(ctx, e.Leases, final.Generation); err != nil {
		return empty, err
	}
	record.Permit, record.DependencyHold = permit, nil
	record.GuardAttempt, record.GuardDigest, record.GuardGeneration = hold.RestoreAttempt, final.Forwarding.Digest, final.Generation
	record.ConfirmedGeneration = final.Generation
	if err := record.save(journal); err != nil {
		return empty, err
	}
	return record.receipt(true), nil
}

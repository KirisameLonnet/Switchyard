//go:build linux

package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

const routedTransitionFile = "routed-transition.json"
const routedTransitionSchema = "switchyard.node-routed-transition.v1"
const maxRoutedJournalBytes = 512 << 10

const (
	transitionForward = iota
	transitionClassify
	transitionFinal
	transitionSteps
)

type routedStep struct {
	Attempt    uint32 `json:"attemptGeneration,omitempty"`
	Digest     string `json:"observedDigest,omitempty"`
	Generation uint32 `json:"observedGeneration,omitempty"`
}

type routedTransitionRecord struct {
	Schema string                      `json:"schemaVersion"`
	Permit domain.RoutedPlanPermit     `json:"permit"`
	Prior  string                      `json:"priorCheckpointSha256"`
	Target string                      `json:"targetProgramSha256"`
	Route  string                      `json:"routeObservationSha256"`
	Guard  domain.LinuxRoutedProgram   `json:"transitionGuard"`
	Steps  [transitionSteps]routedStep `json:"steps"`
}

func (r routedTransitionRecord) valid() bool {
	if r.Schema != routedTransitionSchema || !validJournalDigest(r.Prior) || !validJournalDigest(r.Route) ||
		!validJournalDigest(r.Target) || r.Permit.NodeFence == 0 || r.Permit.ExpectedCurrentRevision == 0 ||
		r.Permit.ExpectedCurrentRevision >= r.Permit.TargetRevision || !r.Guard.GuardNextHop {
		return false
	}
	incomplete := false
	for _, step := range r.Steps {
		if incomplete && step != (routedStep{}) {
			return false
		}
		if step.Digest == "" {
			if step.Generation != 0 {
				return false
			}
			incomplete = true
		} else if !validJournalDigest(step.Digest) || step.Attempt == 0 || step.Generation == 0 {
			return false
		}
	}
	return true
}

func (r routedTransitionRecord) save(journal *nodeJournal) error {
	if !r.valid() {
		return ErrRoutedState
	}
	return journal.writeRecord(routedTransitionFile, maxRoutedJournalBytes, r)
}

func (e RoutedExecutor) advance(ctx context.Context, journal *nodeJournal, current routedJournalRecord, target RoutedAssignment,
	verify func() error, expiry time.Time,
) (RoutedReceipt, error) {
	var empty RoutedReceipt
	p, program := target.Permit, target.Program
	if current.Permit.TargetRevision == p.TargetRevision {
		return e.repeatConfirmed(ctx, journal, current, target, verify)
	}
	// A permit of a different trusted, active authority replaces what the
	// previous authority installed without continuing its epoch and generation.
	handover := authorityHandover(e.AuthorityID, current.AuthorityID, p.AuthorityEpoch, p.AuthorityGeneration)
	if current.Permit.TargetRevision != p.ExpectedCurrentRevision || !handover && (current.Permit.AuthorityEpoch != p.AuthorityEpoch ||
		current.Permit.AuthorityGeneration != p.AuthorityGeneration) || current.Permit.ReleaseResourceID != p.ReleaseResourceID ||
		current.Permit.NodeFence >= p.NodeFence || current.GuardDigest != program.Forwarding.BaseDigest ||
		current.ClassifierDigest != program.Prerouting.BaseDigest {
		return empty, ErrRoutedState
	}
	checkpoint, err := routedDigest(current)
	if err != nil {
		return empty, ErrRoutedState
	}
	targetDigest, err := routedDigest(program)
	if err != nil {
		return empty, ErrRoutedState
	}
	var record routedTransitionRecord
	found, err := journal.readRecord(routedTransitionFile, maxRoutedJournalBytes, &record)
	if err != nil || found && !record.valid() {
		return empty, ErrRoutedState
	}
	if found && finishedRoutedTransition(record, current) {
		found = false
	}
	if found {
		if record.Prior != checkpoint || record.Target != targetDigest || !record.Permit.MatchesRenewal(p) {
			return empty, ErrRoutedState
		}
	} else {
		before, route, err := e.observe(ctx, target)
		if err != nil || before.Prerouting.Digest != current.ClassifierDigest {
			return empty, errors.Join(ErrRoutedState, err)
		}
		preparation := program
		preparation.Routes = routedTransitionPaths(current.Program, program.Routes)
		forwardingBase := current.GuardDigest
		if hold := current.DependencyHold; hold != nil {
			forwardingBase, err = e.heldTransitionBase(ctx, current, before)
			if err != nil {
				return empty, err
			}
			// An unconfirmed restore may already have reopened the old
			// paths. Keep the union of managed sources closed while the
			// replacement classifier is selected and proved.
			preparation.Routes, preparation.Selectors = nil, nil
		}
		if before.Forwarding.Digest != forwardingBase {
			return empty, ErrRoutedState
		}
		preparation.Forwarding.BaseDigest = forwardingBase
		guard, err := linuxnft.PrepareRoutedTransition(ctx, e.NFTPath, p.TenantID, e.Leases, preparation)
		if err != nil {
			return empty, errors.Join(ErrRoutedState, err)
		}
		record = routedTransitionRecord{Schema: routedTransitionSchema, Prior: checkpoint, Target: targetDigest, Route: route, Guard: guard}
	}
	record.Permit = p
	if err := verify(); err != nil {
		return empty, err
	}
	if err := record.save(journal); err != nil {
		return empty, err
	}
	for index, stage := range record.Steps {
		if stage.Digest == "" {
			if err := e.advanceStep(ctx, journal, current, target, &record, index, verify, expiry); err != nil {
				return empty, err
			}
		}
	}
	guard, classifier := record.Steps[transitionFinal], record.Steps[transitionClassify]
	fresh, routes, err := e.observe(ctx, target)
	if err != nil || routes != record.Route || !fresh.Forwarding.Installed || fresh.Forwarding.Digest != guard.Digest ||
		!fresh.Prerouting.Installed || fresh.Prerouting.Digest != classifier.Digest {
		return empty, errors.Join(ErrRoutedState, err)
	}
	if err := verify(); err != nil {
		return empty, err
	}
	if err := linuxnft.ConfirmRoutedGeneration(ctx, e.Leases, fresh.Generation); err != nil {
		return empty, err
	}
	confirmed := routedJournalRecord{Schema: routedJournalSchema, AuthorityID: e.AuthorityID, Permit: p, BindingDigest: current.BindingDigest,
		PreroutingBase: program.Prerouting.BaseDigest, ForwardingBase: program.Forwarding.BaseDigest, RouteDigest: routes,
		GuardAttempt: guard.Attempt, GuardDigest: guard.Digest, GuardGeneration: guard.Generation,
		ClassifierAttempt: classifier.Attempt, ClassifierDigest: classifier.Digest, ConfirmedGeneration: fresh.Generation, Program: &program}
	if err := confirmed.save(journal); err != nil {
		return empty, err
	}
	if e.AuthorityID != "" {
		if err := recordAuthorityPosition(e.AuthorityID, p.AuthorityEpoch, p.AuthorityGeneration); err != nil {
			return empty, err
		}
	}
	return confirmed.receipt(found), nil
}

func routedTransitionPaths(previous *domain.LinuxRoutedProgram, next []domain.LinuxRouteSelection) []domain.LinuxRouteSelection {
	var tunnelDevices map[string]bool
	if previous != nil {
		tunnelDevices = make(map[string]bool)
		for _, route := range previous.Routes {
			if route.WireGuard != nil {
				tunnelDevices[route.Egress] = true
			}
		}
	}
	// A common nftables selector does not prove a common WireGuard peer.
	// Hold these paths until the target classifier and live peer are verified.
	return slices.DeleteFunc(slices.Clone(next), func(route domain.LinuxRouteSelection) bool {
		return route.WireGuard != nil || tunnelDevices[route.Egress]
	})
}

func (e RoutedExecutor) advanceStep(ctx context.Context, journal *nodeJournal, current routedJournalRecord, target RoutedAssignment,
	record *routedTransitionRecord, stage int, verify func() error, expiry time.Time,
) error {
	p, program := target.Permit, target.Program
	native, route, err := e.observe(ctx, target)
	if err != nil || route != record.Route {
		return errors.Join(ErrRoutedState, err)
	}
	holding, err := linuxnft.ObserveRouted(ctx, e.NFTPath, p.TenantID, e.Leases, record.Guard)
	if err != nil || holding.Generation != native.Generation || holding.Forwarding.Digest != native.Forwarding.Digest ||
		holding.Prerouting.Digest != native.Prerouting.Digest {
		return errors.Join(ErrRoutedState, err)
	}

	var live linuxnft.RoutedChainObservation
	var base string
	switch stage {
	case transitionForward:
		if native.Prerouting.Digest != current.ClassifierDigest {
			return ErrRoutedState
		}
		live, base = holding.Forwarding, record.Guard.Forwarding.BaseDigest
	case transitionClassify:
		if !holding.Forwarding.Installed || holding.Forwarding.Digest != record.Steps[transitionForward].Digest {
			return ErrRoutedState
		}
		live, base = native.Prerouting, current.ClassifierDigest
	case transitionFinal:
		if !native.Prerouting.Installed || native.Prerouting.Digest != record.Steps[transitionClassify].Digest {
			return ErrRoutedState
		}
		live, base = native.Forwarding, record.Steps[transitionForward].Digest
	}
	step := &record.Steps[stage]
	if live.Digest != base && (!live.Installed || step.Attempt == 0) {
		return ErrRoutedState
	}
	if !live.Installed || step.Attempt == 0 {
		step.Attempt = native.Generation
		if err := record.save(journal); err != nil {
			return err
		}
	}
	if !live.Installed {
		if err := verify(); err != nil {
			return err
		}
		switch stage {
		case transitionForward:
			native, err = linuxnft.ActivateRoutedForwarding(ctx, e.NFTPath, p.TenantID, e.Leases, record.Guard, holding, expiry)
			live = native.Forwarding
		case transitionClassify:
			native, err = linuxnft.ActivateRoutedPrerouting(ctx, e.NFTPath, p.TenantID, e.Leases, program, holding, record.Steps[transitionForward].Digest, expiry)
			live = native.Prerouting
		case transitionFinal:
			program.Prerouting.BaseDigest, program.Forwarding.BaseDigest = native.Prerouting.Digest, base
			native, err = linuxnft.ActivateRoutedForwarding(ctx, e.NFTPath, p.TenantID, e.Leases, program, native, expiry)
			live = native.Forwarding
		}
		if err != nil || !live.Installed {
			return errors.Join(ErrRoutedState, err)
		}
	}
	step.Digest, step.Generation = live.Digest, native.Generation
	return record.save(journal)
}

func (e RoutedExecutor) repeatConfirmed(ctx context.Context, journal *nodeJournal, current routedJournalRecord,
	target RoutedAssignment, verify func() error,
) (RoutedReceipt, error) {
	var empty RoutedReceipt
	if !current.Permit.MatchesRenewal(target.Permit) {
		return empty, ErrRoutedAuthorization
	}
	native, route, err := e.observe(ctx, target)
	if err != nil || route != current.RouteDigest || !native.Forwarding.Installed || !native.Prerouting.Installed ||
		native.Forwarding.Digest != current.GuardDigest || native.Prerouting.Digest != current.ClassifierDigest {
		return empty, errors.Join(ErrRoutedState, err)
	}
	if err := verify(); err != nil {
		return empty, err
	}
	if err := linuxnft.ConfirmRoutedGeneration(ctx, e.Leases, native.Generation); err != nil {
		return empty, err
	}
	if !reflect.DeepEqual(current.Permit, target.Permit) || current.Program == nil {
		current.Permit = target.Permit
		current.Program = &target.Program
		if err := current.save(journal); err != nil {
			return empty, err
		}
	}
	return current.receipt(true), nil
}

func finishedRoutedTransition(transition routedTransitionRecord, current routedJournalRecord) bool {
	return transition.Permit.TargetRevision == current.Permit.TargetRevision &&
		transition.Steps[transitionFinal].Digest == current.GuardDigest &&
		transition.Steps[transitionClassify].Digest == current.ClassifierDigest
}

func routedDigest(value any) (string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

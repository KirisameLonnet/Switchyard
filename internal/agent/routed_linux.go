//go:build linux

package agent

import (
	"context"
	"errors"
	"reflect"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
	"switchyard/internal/platform/linuxroute"
)

var ErrRoutedAuthorization = errors.New("live node routed authorization did not match the operation")
var ErrRoutedState = errors.New("node routed state requires reconciliation")

const routedJournalFile = "routed.json"
const routedJournalSchema = "switchyard.node-routed-journal.v1"

type RoutedExecutor struct {
	JournalDirectory string                   `json:"journalDirectory"`
	NFTPath          string                   `json:"nftPath"`
	Leases           linuxnft.RoutedLease     `json:"leases"`
	ReturnTable      uint32                   `json:"returnTable"`
	MeshRoutePool    *domain.LinuxMeshPool    `json:"meshRoutePool,omitempty"`
	DNS              *LinuxStageDNSProfile    `json:"dns,omitempty"`
	RestartDNS       linuxnft.LinuxDNSRestart `json:"-"`
	// LocalLease is the node's own OUTPUT classification chain. It is optional:
	// a node that declares no local policy leaves it nil and installs nothing.
	LocalLease *linuxnft.LocalLease `json:"localLease,omitempty"`
	// AuthorityID is the authority of the control plane the permit was fetched
	// from. It is recorded beside the installed permit so a later artifact of a
	// different trusted authority is recognised as a handover. It is not part of
	// the executor binding digest.
	AuthorityID string `json:"-"`
}

type RoutedAssignment struct {
	Permit  domain.RoutedPlanPermit
	Program domain.LinuxRoutedProgram
}

type RoutedAuthorizer func(context.Context) (RoutedAssignment, error)

type RoutedReceipt struct {
	Permit           domain.RoutedPlanPermit `json:"-"`
	OperationID      string                  `json:"operationId"`
	WorkID           string                  `json:"workId"`
	PlanHash         string                  `json:"planHash"`
	NodeFence        uint64                  `json:"nodeFence"`
	TargetRevision   uint64                  `json:"targetRevision"`
	GuardDigest      string                  `json:"guardDigest"`
	ClassifierDigest string                  `json:"classifierDigest"`
	RouteDigest      string                  `json:"routeObservationSha256"`
	Reconciled       bool                    `json:"reconciled"`
}

type routedJournalRecord struct {
	Schema              string                     `json:"schemaVersion"`
	AuthorityID         string                     `json:"authorityId,omitempty"`
	Permit              domain.RoutedPlanPermit    `json:"permit"`
	BindingDigest       string                     `json:"bindingSha256"`
	PreroutingBase      string                     `json:"preroutingBaseDigest"`
	ForwardingBase      string                     `json:"forwardingBaseDigest"`
	RouteDigest         string                     `json:"routeObservationSha256"`
	GuardAttempt        uint32                     `json:"guardAttemptGeneration"`
	GuardDigest         string                     `json:"guardDigest,omitempty"`
	GuardGeneration     uint32                     `json:"guardGeneration,omitempty"`
	ClassifierAttempt   uint32                     `json:"classifierAttemptGeneration,omitempty"`
	ClassifierDigest    string                     `json:"classifierDigest,omitempty"`
	ConfirmedGeneration uint32                     `json:"confirmedGeneration,omitempty"`
	Program             *domain.LinuxRoutedProgram `json:"confirmedProgram,omitempty"`
	DependencyHold      *routedDependencyHold      `json:"dependencyHold,omitempty"`
}

func (r routedJournalRecord) valid() bool {
	if r.Schema != routedJournalSchema || !validJournalDigest(r.BindingDigest) || !validJournalDigest(r.PreroutingBase) ||
		!validJournalDigest(r.ForwardingBase) || !validJournalDigest(r.RouteDigest) || r.GuardAttempt == 0 ||
		r.Permit.OperationID == "" || r.Permit.NodeFence == 0 || r.Permit.ReleaseWorkID == "" ||
		!validJournalDigest(r.Permit.PlanHash) || !validJournalDigest(r.Permit.ArtifactDigest) {
		return false
	}
	if r.Program != nil && (r.ClassifierDigest == "" || r.Program.NodeID != r.Permit.NodeID ||
		r.Program.NamespaceID != r.Permit.NamespaceID || !r.Program.GuardNextHop) {
		return false
	}
	if hold := r.DependencyHold; hold != nil && (r.Program == nil || !hold.valid(r.Permit)) {
		return false
	}
	if r.GuardDigest == "" {
		return r.GuardGeneration == 0 && r.ClassifierAttempt == 0 && r.ClassifierDigest == "" && r.ConfirmedGeneration == 0
	}
	if !validJournalDigest(r.GuardDigest) || r.GuardGeneration == 0 {
		return false
	}
	if r.ClassifierDigest == "" {
		return r.ConfirmedGeneration == 0
	}
	return validJournalDigest(r.ClassifierDigest) && r.ConfirmedGeneration != 0 && r.ClassifierAttempt != 0
}

func (r routedJournalRecord) save(journal *nodeJournal) error {
	if !r.valid() {
		return ErrRoutedState
	}
	return journal.writeRecord(routedJournalFile, maxRoutedJournalBytes, r)
}

// ApplyRouted changes the protecting forward chain before enabling ingress.
// An interrupted installation can be reconciled against the journal.
func (e RoutedExecutor) ApplyRouted(ctx context.Context, authorize RoutedAuthorizer) (RoutedReceipt, error) {
	var empty RoutedReceipt
	if ctx == nil || authorize == nil {
		return empty, ErrRoutedAuthorization
	}
	journal, err := openNodeJournal(e.JournalDirectory)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	if locked, err := readRoutedConflict(journal); err != nil || locked != nil {
		return empty, errors.Join(ErrRoutedConflict, err)
	}
	assignment, err := authorize(ctx)
	if err != nil {
		return empty, errors.Join(ErrRoutedAuthorization, err)
	}
	p, program := assignment.Permit, assignment.Program
	expiry, err := time.Parse(time.RFC3339, p.ExpiresAt)
	if err != nil || !time.Now().Before(expiry) || p.TargetRevision <= p.ExpectedCurrentRevision ||
		!program.GuardNextHop || p.TenantID != e.Leases.Prerouting.TenantID || p.NodeID != program.NodeID || p.NamespaceID != program.NamespaceID {
		return empty, ErrRoutedAuthorization
	}
	if err := e.checkAuthority(p); err != nil {
		return empty, err
	}
	verify := func() error {
		current, err := authorize(ctx)
		if err != nil || !time.Now().Before(expiry) || !reflect.DeepEqual(current, assignment) {
			return errors.Join(ErrRoutedAuthorization, err)
		}
		return nil
	}
	var record routedJournalRecord
	found, err := journal.readRecord(routedJournalFile, maxRoutedJournalBytes, &record)
	bindingDigest, bindingErr := routedDigest(e)
	if err != nil || bindingErr != nil {
		return empty, ErrRoutedState
	}
	if found && record.DependencyHold != nil && record.Permit.TargetRevision == p.TargetRevision {
		if !record.valid() || record.BindingDigest != bindingDigest {
			return empty, ErrRoutedState
		}
		return e.restoreRoutedDependency(ctx, journal, record, assignment, verify, expiry)
	}
	if p.ExpectedCurrentRevision != 0 {
		if !found || !record.valid() || record.ClassifierDigest == "" || record.BindingDigest != bindingDigest {
			return empty, ErrRoutedState
		}
		return e.advance(ctx, journal, record, assignment, verify, expiry)
	}
	if found && (!record.valid() || record.BindingDigest != bindingDigest || !record.Permit.MatchesRenewal(p) ||
		record.PreroutingBase != program.Prerouting.BaseDigest || record.ForwardingBase != program.Forwarding.BaseDigest) {
		return empty, ErrRoutedState
	}
	if !found {
		if _, err := linuxnft.PrepareRouted(ctx, e.NFTPath, p.TenantID, e.Leases, program); err != nil {
			return empty, err
		}
	}
	native, routeDigest, err := e.observe(ctx, assignment)
	if err != nil {
		return empty, err
	}
	if found && record.RouteDigest != routeDigest {
		return empty, ErrRoutedState
	}
	if !found {
		if native.Prerouting.Digest != program.Prerouting.BaseDigest || native.Forwarding.Digest != program.Forwarding.BaseDigest {
			return empty, ErrRoutedState
		}
		record = routedJournalRecord{Schema: routedJournalSchema, BindingDigest: bindingDigest, PreroutingBase: program.Prerouting.BaseDigest,
			ForwardingBase: program.Forwarding.BaseDigest, RouteDigest: routeDigest, GuardAttempt: native.Generation}
	}
	changedPermit := !found || !reflect.DeepEqual(record.Permit, p)
	record.Permit = p
	record.AuthorityID = e.AuthorityID
	if err := verify(); err != nil {
		return empty, err
	}
	if changedPermit {
		if err := record.save(journal); err != nil {
			return empty, err
		}
	}
	if record.GuardDigest == "" {
		if native.Prerouting.Digest != record.PreroutingBase {
			return empty, ErrRoutedState
		}
		if !native.Forwarding.Installed {
			if native.Forwarding.Digest != record.ForwardingBase {
				return empty, ErrRoutedState
			}
			if record.GuardAttempt != native.Generation {
				record.GuardAttempt = native.Generation
				if err := record.save(journal); err != nil {
					return empty, err
				}
			}
			if err := verify(); err != nil {
				return empty, err
			}
			native, err = linuxnft.ActivateRoutedForwarding(ctx, e.NFTPath, p.TenantID, e.Leases, program, native, expiry)
			if err != nil {
				return empty, errors.Join(ErrRoutedState, err)
			}
		}
		record.GuardDigest, record.GuardGeneration = native.Forwarding.Digest, native.Generation
		if err := record.save(journal); err != nil {
			return empty, err
		}
	}
	native, routeDigest, err = e.observe(ctx, assignment)
	if err != nil || routeDigest != record.RouteDigest || !native.Forwarding.Installed || native.Forwarding.Digest != record.GuardDigest {
		return empty, errors.Join(ErrRoutedState, err)
	}
	needConfirm := record.ClassifierDigest == ""
	if !needConfirm {
		if !native.Prerouting.Installed || native.Prerouting.Digest != record.ClassifierDigest {
			return empty, ErrRoutedState
		}
	} else {
		if native.Prerouting.Digest != record.PreroutingBase && (record.ClassifierAttempt == 0 || !native.Prerouting.Installed) {
			return empty, ErrRoutedState
		}
		if record.ClassifierAttempt == 0 || !native.Prerouting.Installed {
			record.ClassifierAttempt = native.Generation
			if err := record.save(journal); err != nil {
				return empty, err
			}
		}
		if !native.Prerouting.Installed {
			if err := verify(); err != nil {
				return empty, err
			}
			native, err = linuxnft.ActivateRoutedPrerouting(ctx, e.NFTPath, p.TenantID, e.Leases, program, native, record.GuardDigest, expiry)
			if err != nil {
				return empty, errors.Join(ErrRoutedState, err)
			}
		}
		confirmed, path, err := e.observe(ctx, assignment)
		if err != nil || path != record.RouteDigest || confirmed.Prerouting != native.Prerouting || confirmed.Forwarding != native.Forwarding {
			return empty, errors.Join(ErrRoutedState, err)
		}
		native = confirmed
		record.ClassifierDigest, record.ConfirmedGeneration = confirmed.Prerouting.Digest, confirmed.Generation
	}
	if err := verify(); err != nil {
		return empty, err
	}
	if err := linuxnft.ConfirmRoutedGeneration(ctx, e.Leases, native.Generation); err != nil {
		return empty, err
	}
	if needConfirm || record.Program == nil {
		record.Program = &program
		if err := record.save(journal); err != nil {
			return empty, err
		}
	}
	if err := recordAuthorityPosition(e.AuthorityID, p.AuthorityEpoch, p.AuthorityGeneration); e.AuthorityID != "" && err != nil {
		return empty, err
	}
	return record.receipt(found), nil
}

func (r routedJournalRecord) receipt(reconciled bool) RoutedReceipt {
	p := r.Permit
	return RoutedReceipt{Permit: p, OperationID: p.OperationID, PlanHash: p.PlanHash, NodeFence: p.NodeFence, WorkID: p.ReleaseWorkID,
		TargetRevision: p.TargetRevision, GuardDigest: r.GuardDigest, ClassifierDigest: r.ClassifierDigest,
		RouteDigest: r.RouteDigest, Reconciled: reconciled}
}

func (e RoutedExecutor) observe(ctx context.Context, a RoutedAssignment) (linuxnft.RoutedNFTObservation, string, error) {
	native, err := linuxnft.ObserveRouted(ctx, e.NFTPath, a.Permit.TenantID, e.Leases, a.Program)
	if err != nil {
		return native, "", err
	}
	digest, err := e.observeRoutedPaths(ctx, a.Program, native.Generation)
	return native, digest, err
}

func (e RoutedExecutor) observeRoutedPaths(ctx context.Context, program domain.LinuxRoutedProgram, nativeGeneration uint32) (string, error) {
	lease := e.Leases.Prerouting
	routes, err := linuxroute.InspectProgram(ctx, program, lease.Device, lease.Inode, e.ReturnTable)
	if err != nil {
		return "", err
	}
	if err := linuxnft.ConfirmRoutedGeneration(ctx, e.Leases, nativeGeneration); err != nil {
		return "", err
	}
	return routes.Digest, nil
}

// checkAuthority is the read-only admission test of a permit against the
// node's per-authority registry (see AuthorityRegistry). It is a no-op for
// single-authority nodes.
func (e RoutedExecutor) checkAuthority(p domain.RoutedPlanPermit) error {
	if routeAuthorityRegistry.Load() == nil {
		return nil
	}
	if err := checkAuthorityPosition(e.AuthorityID, p.AuthorityEpoch, p.AuthorityGeneration); err != nil {
		return errors.Join(ErrRoutedAuthorization, err)
	}
	return nil
}

//go:build freebsd

package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
	"switchyard/internal/domain"
	"switchyard/internal/platform/durablefile"
	"switchyard/internal/platform/opnsense"
)

const opnsenseWatchLock = ".gateway-watch"
const opnsenseConfirmationWindow = 35 * time.Second

var ErrOPNsenseWatch = errors.New("OPNsense local gateway recovery service is unavailable")
var ErrOPNsenseDeadline = errors.New("OPNsense local gateway confirmation deadline expired")

type opnsenseRecovery struct {
	PreparedAt   time.Time                     `json:"preparedAt"`
	Deadline     time.Time                     `json:"deadline"`
	Rules        []domain.OPNsenseRuleEvidence `json:"rules"`
	Ingress      []opnsense.IngressIdentity    `json:"ingress"`
	ReturnRoutes []domain.OPNsenseReturnRoute  `json:"returnRoutes,omitempty"`
}

func newOPNsenseRecovery(a OPNsenseAssignment, now, expiry time.Time) *opnsenseRecovery {
	deadline := now.Add(opnsenseConfirmationWindow)
	if expiry.Before(deadline) {
		deadline = expiry
	}
	return &opnsenseRecovery{PreparedAt: now, Deadline: deadline, Rules: a.Rules, Ingress: a.Ingress, ReturnRoutes: a.ReturnRoutes}
}

func (r *opnsenseRecovery) valid(p domain.OPNsensePlanPermit) bool {
	expiry, err := time.Parse(time.RFC3339, p.ExpiresAt)
	if err != nil || r.PreparedAt.IsZero() || !r.Deadline.After(r.PreparedAt) ||
		r.Deadline.Sub(r.PreparedAt) > opnsenseConfirmationWindow || r.Deadline.After(expiry) ||
		len(r.Rules) == 0 || len(r.Rules) != len(p.Leases) || len(r.Ingress) == 0 ||
		!opnsense.ValidGatewayReturnRoutes(r.Rules, r.ReturnRoutes) {
		return false
	}
	owners := make(map[domain.OPNsenseRuleLease]bool, len(p.Leases))
	for _, lease := range p.Leases {
		if !lease.Valid() || owners[lease] {
			return false
		}
		owners[lease] = true
	}
	for _, proof := range r.Rules {
		lease := domain.OPNsenseRuleLease{UUID: proof.Rule.UUID, Lease: proof.Rule.Lease}
		if !proof.Valid() || !owners[lease] {
			return false
		}
		delete(owners, lease)
	}
	for _, ingress := range r.Ingress {
		if ingress.Device == "" || !ingress.Source.IsValid() {
			return false
		}
	}
	return true
}

func (r *opnsenseRecovery) due(now time.Time) bool {
	// After reboot the RTC may be behind the time of the durable write.
	// Treat a regressed local clock as an unconfirmed installation.
	return now.Before(r.PreparedAt) || !now.Before(r.Deadline)
}

func ensureOPNsenseJournalDirectory() error {
	path := opnsense.GatewayJournalDirectory
	if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return ErrJournal
	}
	parent, err := os.Open(filepath.Dir(path))
	if err != nil {
		return ErrJournal
	}
	if err := errors.Join(durablefile.Sync(int(parent.Fd())), parent.Close()); err != nil {
		return errors.Join(ErrJournal, err)
	}
	return nil
}

func requireOPNsenseWatch(journal *nodeJournal) error {
	lock, err := openPrivateFile(journal.dir, opnsenseWatchLock, unix.O_RDWR)
	if err != nil {
		return ErrOPNsenseWatch
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		return ErrOPNsenseWatch
	}
	return nil
}

// VerifyOPNsenseRecoveryWatch checks the separate local recovery process
// without modifying the policy journal or taking over its recovery lease.
func VerifyOPNsenseRecoveryWatch() error {
	j, err := openNodeJournalRaw(opnsense.GatewayJournalDirectory)
	if err != nil {
		return err
	}
	defer j.close()
	return requireOPNsenseWatch(j)
}

// WatchOPNsenseGateway owns the local recovery lease. It uses the exact inverse
// captured before mutation, even when the management link and authorities are
// unavailable. The native service brings it back after a process or node restart.
func WatchOPNsenseGateway(ctx context.Context, report func(string)) error {
	if ctx == nil || report == nil || os.Geteuid() != 0 {
		return ErrOPNsenseWatch
	}
	if err := ensureOPNsenseJournalDirectory(); err != nil {
		return err
	}
	journal, err := openNodeJournalRaw(opnsense.GatewayJournalDirectory)
	if err != nil {
		return err
	}
	if _, _, err := readRouteAuthorityFence(journal, nil); err != nil {
		journal.close()
		return err
	}
	lease, err := openPrivateFile(journal.dir, opnsenseWatchLock, unix.O_RDWR|unix.O_CREAT)
	journal.close()
	if err != nil {
		return ErrOPNsenseWatch
	}
	defer lease.Close()
	if err := unix.Flock(int(lease.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return ErrOPNsenseWatch
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var last string
	for ctx.Err() == nil {
		plan, err := recoverExpiredOPNsenseGateway(ctx, time.Now())
		switch {
		case err == nil:
			last = ""
			if plan != "" {
				report("restored unconfirmed OPNsense gateway batch " + plan)
			}
		case !errors.Is(err, ErrJournalBusy):
			if message := err.Error(); message != last {
				last = message
				report(message)
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
	return nil
}

func recoverExpiredOPNsenseGateway(ctx context.Context, now time.Time) (string, error) {
	journal, err := openNodeJournalRaw(opnsense.GatewayJournalDirectory)
	if err != nil {
		return "", err
	}
	defer journal.close()
	policy, err := readOPNsensePolicy(journal)
	if err != nil {
		return "", err
	}
	if policy.Phase != "" && policy.Phase != "restored" {
		if policy.Stage != nil {
			assignment := policy.Stage.Protection.Assignment
			fence, fenced, _, err := readRouteAuthorityFenceFor(journal, assignment.AuthorityID, nil)
			if err != nil || fenced && !routeFenceAdmits(fence, assignment.Scope, assignment.Platform, assignment.AuthorityID, assignment.Epoch, assignment.AuthorityGeneration) {
				return "", errors.Join(ErrRouteAuthorityFenced, err)
			}
		}
		if policy.Stage != nil && policy.Stage.Guard != nil {
			guard := policy.Stage.Guard
			if guard.Change.Action == "resume" && guard.Observed == "" && !guard.Recovered && !guard.Change.ValidAt(now) {
				recovery, stop := context.WithTimeout(ctx, 45*time.Second)
				defer stop()
				return policy.Permit.PlanHash, restoreStagedPFGuard(recovery, journal, policy)
			}
		}
		if policy.Phase == "verified" || policy.Phase == "conflict" {
			return "", nil
		}
		if policy.Phase != "restoring" && !now.Before(policy.PreparedAt) && now.Before(policy.Deadline) {
			return "", nil
		}
		recovery, cancel := context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
		if err := restoreOPNsensePolicy(recovery, journal, policy); err != nil {
			return "", err
		}
		return policy.Permit.PlanHash, nil
	}
	var record opnsenseJournalRecord
	found, err := journal.readRecord(opnsenseJournalName, opnsenseJournalLimit, &record)
	if err != nil || found && !record.valid() {
		return "", ErrJournal
	}
	if !found || record.Phase == "restored" || record.Phase == "conflict" {
		return "", nil
	}
	if record.Phase == "verified" {
		if record.StageStepID == "" {
			return "", nil
		}
		sealed, err := finalizedOPNsenseStageActivation(journal, record)
		if err != nil || sealed {
			return "", err
		}
	}
	fence, fenced, _, err := readRouteAuthorityFenceFor(journal, record.AuthorityID, nil)
	if err != nil {
		return "", err
	}
	if fenced && !routeFenceAdmits(fence, record.Permit.NodeRecoveryScope, "opnsense", record.AuthorityID, record.Permit.AuthorityEpoch, record.Permit.AuthorityGeneration) {
		return "", ErrRouteAuthorityFenced
	}
	recovery := record.Recovery
	if recovery == nil {
		return "", errors.New("OPNsense gateway journal has no durable inverse; activation is uncertain")
	}
	if record.Phase != "restoring" && !recovery.due(now) {
		return "", nil
	}
	if record.Phase == "prepared" {
		record.Phase = "restored"
		return record.Permit.PlanHash, record.save(journal)
	}
	if err := opnsense.CheckGatewayMutationSupport(ctx); err != nil {
		return "", err
	}
	err = restoreOPNsenseGateway(ctx, journal, record, OPNsenseAssignment{Permit: record.Permit,
		Rules: recovery.Rules, Ingress: recovery.Ingress, ReturnRoutes: recovery.ReturnRoutes})
	if err != nil {
		return "", fmt.Errorf("unconfirmed OPNsense gateway batch %s: %w", record.Permit.PlanHash, err)
	}
	return record.Permit.PlanHash, nil
}

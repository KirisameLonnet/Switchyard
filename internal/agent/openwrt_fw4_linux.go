//go:build linux

package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
)

const openWrtFW4JournalDir = "/etc/switchyard/fw4-journal"
const openWrtFW4Record = "block.json"
const openWrtFW4WatchLock = ".watch"
const openWrtFW4RecordLimit = 1280 << 10
const openWrtConfirmationWindow = 30 * time.Second
const openWrtHealthInterval = 5 * time.Second

var ErrOpenWrtOperation = errors.New("OpenWrt installation requires the exact active scope and durable native state")
var ErrOpenWrtWatch = errors.New("OpenWrt local fw4 recovery service is unavailable")
var ErrOpenWrtDeadline = errors.New("OpenWrt local fw4 confirmation deadline expired")

type OpenWrtBlockAssignment struct {
	AuthorityID         string `json:"-"`
	AuthorityGeneration uint64 `json:"-"`
	Permit              domain.InitialBlockPermit
	Plan                domain.OpenWrtForwardBlockPlan
	Predecessor         *domain.SignedOpenWrtBlockInstallation
}

type OpenWrtBlockResult struct {
	OperationID       string `json:"operationId"`
	PlanHash          string `json:"planHash"`
	WorkID            string `json:"workId"`
	TargetRevision    uint64 `json:"targetRevision"`
	ActiveChainDigest string `json:"activeChainSha256"`
	DefinitionsDigest string `json:"definitionsSha256"`
	ManagementDigest  string `json:"managementPathSha256"`
}

type openWrtBlockRecord struct {
	Version             string                    `json:"schemaVersion"`
	AuthorityID         string                    `json:"authorityId,omitempty"`
	AuthorityGeneration uint64                    `json:"authorityGeneration,omitempty"`
	Phase               string                    `json:"phase"`
	Permit              domain.InitialBlockPermit `json:"permit"`
	Change              openwrt.FW4BlockChange    `json:"change"`
	Management          string                    `json:"managementPathSha256"`
	PreparedAt          time.Time                 `json:"preparedAt"`
	Deadline            time.Time                 `json:"deadline"`
	BootID              string                    `json:"bootId"`
	RecoveryUnixTime    int64                     `json:"recoveryUnixTime,omitempty"`
	Result              *OpenWrtBlockResult       `json:"result,omitempty"`
	Previous            *openWrtBlockRecord       `json:"previous,omitempty"`
}

func (r openWrtBlockRecord) matchesOpenWrtPredecessor(a OpenWrtBlockAssignment) bool {
	p := a.Permit
	previousAuthority := r.AuthorityID
	if previousAuthority == "" && a.Predecessor != nil {
		previousAuthority = a.Predecessor.Installation.AuthorityID
	}
	sameAuthority := r.Permit.Epoch == p.Epoch &&
		(previousAuthority == "" && a.AuthorityID == "" || previousAuthority == a.AuthorityID)
	handover := authorityHandover(a.AuthorityID, previousAuthority, p.Epoch, a.AuthorityGeneration)
	if checkAuthorityPosition(a.AuthorityID, p.Epoch, a.AuthorityGeneration) != nil {
		return false
	}
	if r.Phase != "verified" || r.Result == nil || a.Predecessor == nil || (!sameAuthority && !handover) ||
		r.Permit.TenantID != p.TenantID || r.Permit.NodeID != p.NodeID || r.Permit.NamespaceID != p.NamespaceID ||
		r.Permit.ReleaseResourceID != p.ReleaseResourceID || r.Permit.TargetRevision != p.PreviousRevision ||
		r.Permit.InputGeneration >= p.InputGeneration || r.Change.Plan.Lease != a.Plan.Lease ||
		r.Change.Plan.Expected.L3Device != a.Plan.Expected.L3Device || r.Change.Plan.Expected.JumpDigest != a.Plan.Expected.JumpDigest ||
		r.Result.DefinitionsDigest != a.Plan.Expected.DefinitionsDigest {
		return false
	}
	receipt := a.Predecessor.Installation
	raw, err := json.Marshal(a.Predecessor)
	digest := sha256.Sum256(raw)
	return err == nil && hex.EncodeToString(digest[:]) == a.Plan.PreviousReceiptDigest &&
		receipt.Permit == r.Permit && receipt.ActiveChainDigest == r.Result.ActiveChainDigest &&
		receipt.DefinitionsDigest == r.Result.DefinitionsDigest && receipt.ManagementDigest == r.Result.ManagementDigest
}

func validOpenWrtAssignment(a OpenWrtBlockAssignment) (time.Time, bool) {
	p := a.Permit
	expiry, err := time.Parse(time.RFC3339, p.ExpiresAt)
	return expiry, err == nil && expiry.UTC().Format(time.RFC3339) == p.ExpiresAt && p.Platform == domain.InitialBlockOpenWrtFW4 &&
		p.TenantID != "" && p.NodeID != "" && p.NamespaceID != "" && p.Epoch != "" && p.OperationID != "" &&
		p.ReleaseResourceID != "" && p.ReleaseWorkID != "" && p.TargetRevision > 0 && p.InputGeneration > 0 &&
		p.PreviousRevision < p.TargetRevision && (p.PreviousRevision != 0) == (a.Plan.PreviousReceiptDigest != "") &&
		validJournalDigest(p.PlanHash) && validJournalDigest(p.ArtifactDigest) && a.Plan.Valid() && a.Plan.Lease.LeaseID == p.LeaseID
}

func (r openWrtBlockRecord) valid() bool {
	expiry, ok := validOpenWrtAssignment(OpenWrtBlockAssignment{Permit: r.Permit, Plan: r.Change.Plan})
	if !ok || r.Version != "switchyard.openwrt-fw4-journal.v1" || !r.Change.Valid() || !validJournalDigest(r.Management) || uuid.Validate(r.BootID) != nil ||
		r.PreparedAt.IsZero() || !r.Deadline.After(r.PreparedAt) || r.Deadline.Sub(r.PreparedAt) > openWrtConfirmationWindow || r.Deadline.After(expiry) {
		return false
	}
	if r.Previous != nil {
		p := r.Previous
		sameAuthority := p.Permit.Epoch == r.Permit.Epoch &&
			(p.AuthorityID == "" && r.AuthorityID == "" || p.AuthorityID == r.AuthorityID)
		handover := storedAuthorityHandover(r.AuthorityID, p.AuthorityID)
		if r.Phase == "verified" || p.Previous != nil || p.Phase != "verified" || !p.valid() ||
			(!sameAuthority && !handover) || p.Permit.TenantID != r.Permit.TenantID || p.Permit.NodeID != r.Permit.NodeID ||
			p.Permit.NamespaceID != r.Permit.NamespaceID || p.Permit.ReleaseResourceID != r.Permit.ReleaseResourceID ||
			p.Permit.TargetRevision != r.Permit.PreviousRevision || p.Permit.InputGeneration >= r.Permit.InputGeneration ||
			p.Change.Plan.Lease != r.Change.Plan.Lease || p.Management != r.Management ||
			p.Change.Plan.Expected.L3Device != r.Change.Plan.Expected.L3Device || p.Change.Plan.Expected.JumpDigest != r.Change.Plan.Expected.JumpDigest ||
			p.Result.DefinitionsDigest != r.Change.Plan.Expected.DefinitionsDigest {
			return false
		}
	} else if r.Permit.PreviousRevision != 0 && r.Phase != "verified" {
		return false
	}
	switch r.Phase {
	case "activating", "restoring":
		return r.Result == nil && r.RecoveryUnixTime == 0
	case "restored", "conflict":
		return r.Result == nil && r.RecoveryUnixTime >= 0
	case "verified":
		p, result := r.Permit, r.Result
		return r.RecoveryUnixTime == 0 && result != nil && result.OperationID == p.OperationID && result.PlanHash == p.PlanHash &&
			result.WorkID == p.ReleaseWorkID && result.TargetRevision == p.TargetRevision && result.ManagementDigest == r.Management &&
			validJournalDigest(result.ActiveChainDigest) && validJournalDigest(result.DefinitionsDigest)
	}
	return false
}

func (r openWrtBlockRecord) save(j *nodeJournal) error {
	if !r.valid() {
		return ErrJournal
	}
	return j.writeRecord(openWrtFW4Record, openWrtFW4RecordLimit, r)
}

func ApplyOpenWrtBlock(ctx context.Context, management openwrt.ManagementPath,
	authorize func(context.Context) (OpenWrtBlockAssignment, error),
) (OpenWrtBlockResult, error) {
	var empty OpenWrtBlockResult
	if ctx == nil || authorize == nil || os.Geteuid() != 0 {
		return empty, ErrOpenWrtOperation
	}
	a, err := authorize(ctx)
	if err != nil {
		return empty, err
	}
	expiry, ok := validOpenWrtAssignment(a)
	if !ok || !time.Now().Before(expiry) || (a.Permit.PreviousRevision != 0) != (a.Predecessor != nil) {
		return empty, ErrOpenWrtOperation
	}
	if err := checkAuthorityPosition(a.AuthorityID, a.Permit.Epoch, a.AuthorityGeneration); err != nil {
		return empty, errors.Join(ErrOpenWrtOperation, err)
	}
	if err := ensureOpenWrtJournal(); err != nil {
		return empty, err
	}
	j, err := openNodeJournal(openWrtFW4JournalDir)
	if err != nil {
		return empty, err
	}
	defer j.close()
	policy, policyErr := readOpenWrtPolicyRecord(j)
	if policyErr != nil || policy.Phase != "" && policy.Phase != "restored" {
		return empty, ErrOpenWrtOperation
	}
	routed, err := readOpenWrtRoutedRecord(j)
	if err != nil {
		return empty, err
	}
	if routed.Phase != "" && routed.Phase != "restored" {
		return empty, ErrOpenWrtOperation
	}
	var r openWrtBlockRecord
	found, err := j.readRecord(openWrtFW4Record, openWrtFW4RecordLimit, &r)
	if err != nil || found && !r.valid() {
		return empty, ErrJournal
	}
	var previous *openWrtBlockRecord
	if found && r.Permit != a.Permit {
		if !r.matchesOpenWrtPredecessor(a) {
			return empty, ErrOpenWrtOperation
		}
		copy := r
		previous = &copy
		found = false
	}
	if found && r.Permit == a.Permit && (r.AuthorityID != "" && a.AuthorityID != "" && r.AuthorityID != a.AuthorityID) {
		return empty, ErrOpenWrtOperation
	}
	if found && (!reflect.DeepEqual(r.Change.Plan, a.Plan) || r.Previous != nil && !r.Previous.matchesOpenWrtPredecessor(a)) ||
		!found && a.Permit.PreviousRevision != 0 && previous == nil {
		return empty, ErrOpenWrtOperation
	}
	verify := func(ctx context.Context) error {
		fresh, err := authorize(ctx)
		if err != nil || !reflect.DeepEqual(fresh, a) || !time.Now().Before(expiry) {
			return errors.Join(ErrOpenWrtOperation, err)
		}
		return nil
	}
	if found && r.Phase == "verified" {
		if _, err := openwrt.ObserveInstalledFW4Block(ctx, a.Plan); err != nil {
			return empty, err
		}
		path, err := openwrt.ObserveManagementPath(ctx, management, a.Plan.Expected.L3Device)
		if err != nil || path != r.Management {
			return empty, errors.Join(openwrt.ErrManagementPath, err)
		}
		return *r.Result, verify(ctx)
	}
	if err := requireOpenWrtWatch(j); err != nil {
		return empty, err
	}
	if found && r.Phase != "activating" {
		return empty, ErrOpenWrtOperation
	}
	boot, err := openWrtBootID()
	if err != nil {
		return empty, err
	}
	if !found {
		if previous != nil {
			observed, err := openwrt.ObserveInstalledFW4Block(ctx, previous.Change.Plan)
			if err != nil || observed.ActiveChainDigest != a.Plan.Expected.ActiveChainDigest {
				return empty, errors.Join(openwrt.ErrFW4Readback, err)
			}
		}
		change, err := openwrt.PrepareFW4BlockChange(ctx, a.Plan)
		if err != nil {
			return empty, err
		}
		path, err := openwrt.ObserveManagementPath(ctx, management, a.Plan.Expected.L3Device)
		if err != nil {
			return empty, err
		}
		if previous != nil && path != previous.Management {
			return empty, openwrt.ErrManagementPath
		}
		now := time.Now().UTC()
		if !now.Before(expiry) {
			return empty, ErrOpenWrtDeadline
		}
		deadline := now.Add(openWrtConfirmationWindow)
		if expiry.Before(deadline) {
			deadline = expiry
		}
		r = openWrtBlockRecord{Version: "switchyard.openwrt-fw4-journal.v1", AuthorityID: a.AuthorityID, AuthorityGeneration: a.AuthorityGeneration,
			Phase: "activating", Permit: a.Permit,
			Change: change, Management: path, PreparedAt: now, Deadline: deadline, BootID: boot, Previous: previous}
		if err := r.save(j); err != nil {
			return empty, err
		}
	}
	err = ErrOpenWrtDeadline
	var result OpenWrtBlockResult
	if r.BootID == boot {
		result, err = activateOpenWrtBlock(ctx, j, r, management, verify)
	}
	if err != nil {
		recovery, stop := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer stop()
		return empty, errors.Join(err, restoreOpenWrtBlock(recovery, j, r))
	}
	return result, nil
}

func activateOpenWrtBlock(ctx context.Context, j *nodeJournal, r openWrtBlockRecord, management openwrt.ManagementPath,
	verify func(context.Context) error,
) (OpenWrtBlockResult, error) {
	var empty OpenWrtBlockResult
	if time.Now().Before(r.PreparedAt) || !time.Now().Before(r.Deadline) {
		return empty, ErrOpenWrtDeadline
	}
	ctx, stop := context.WithDeadline(ctx, r.Deadline)
	defer stop()
	plan := r.Change.Plan
	observed, err := openwrt.ObserveInstalledFW4Block(ctx, plan)
	if err != nil {
		observed, err = openwrt.ActivateFW4BlockChange(ctx, r.Change, func() error { return verify(ctx) })
		if err != nil {
			return empty, err
		}
	}
	path, err := openwrt.ObserveManagementPath(ctx, management, plan.Expected.L3Device)
	if err != nil || path != r.Management {
		return empty, errors.Join(openwrt.ErrManagementPath, err)
	}
	if err := verify(ctx); err != nil {
		return empty, err
	}
	if ctx.Err() != nil || !time.Now().Before(r.Deadline) {
		return empty, ErrOpenWrtDeadline
	}
	if err := requireOpenWrtWatch(j); err != nil {
		return empty, err
	}
	result := OpenWrtBlockResult{OperationID: r.Permit.OperationID, PlanHash: r.Permit.PlanHash, WorkID: r.Permit.ReleaseWorkID,
		TargetRevision: r.Permit.TargetRevision, ActiveChainDigest: observed.ActiveChainDigest, DefinitionsDigest: observed.DefinitionsDigest,
		ManagementDigest: path}
	r.Phase, r.Result, r.Previous = "verified", &result, nil
	if err := r.save(j); err != nil {
		return empty, err
	}
	if r.AuthorityID != "" {
		if err := recordAuthorityPosition(r.AuthorityID, r.Permit.Epoch, r.AuthorityGeneration); err != nil {
			return empty, err
		}
	}
	return result, nil
}

func ensureOpenWrtJournal() error {
	if _, err := os.Lstat("/etc/openwrt_release"); err != nil {
		return openwrt.ErrPlatform
	}
	parentFD, err := unix.Open("/etc/switchyard", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return ErrJournal
	}
	defer unix.Close(parentFD)
	var stat unix.Stat_t
	if unix.Fstat(parentFD, &stat) != nil || stat.Uid != 0 || stat.Mode&0022 != 0 {
		return ErrJournal
	}
	if err := unix.Mkdirat(parentFD, "fw4-journal", 0700); err != nil && !errors.Is(err, unix.EEXIST) {
		return ErrJournal
	}
	return unix.Fsync(parentFD)
}

func requireOpenWrtWatch(j *nodeJournal) error {
	f, err := openPrivateFile(j.dir, openWrtFW4WatchLock, unix.O_RDWR)
	if err != nil {
		return ErrOpenWrtWatch
	}
	defer f.Close()
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		return ErrOpenWrtWatch
	}
	return nil
}

func restoreOpenWrtBlock(ctx context.Context, j *nodeJournal, r openWrtBlockRecord) error {
	r.Phase, r.Result = "restoring", nil
	if err := r.save(j); err != nil {
		return err
	}
	err := openwrt.RestoreFW4BlockChange(ctx, r.Change)
	if errors.Is(err, openwrt.ErrFW4FragmentConflict) {
		recordExternalConflict()
		r.Phase = "conflict"
		r.RecoveryUnixTime = time.Now().Unix()
		return errors.Join(err, r.save(j))
	}
	if err != nil {
		return err
	}
	if r.Previous != nil {
		return r.Previous.save(j)
	}
	r.Phase = "restored"
	r.RecoveryUnixTime = time.Now().Unix()
	return r.save(j)
}

func openWrtBootID() (string, error) {
	raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	id := strings.TrimSpace(string(raw))
	if err != nil || uuid.Validate(id) != nil {
		return "", ErrJournal
	}
	return id, nil
}

func WatchOpenWrtFW4(ctx context.Context, report func(string)) error {
	if ctx == nil || report == nil || os.Geteuid() != 0 {
		return ErrOpenWrtWatch
	}
	if err := ensureOpenWrtJournal(); err != nil {
		return err
	}
	boot, err := openWrtBootID()
	if err != nil {
		return err
	}
	j, err := openNodeJournal(openWrtFW4JournalDir)
	if err != nil {
		return err
	}
	lease, err := openPrivateFile(j.dir, openWrtFW4WatchLock, unix.O_RDWR|unix.O_CREAT)
	j.close()
	if err != nil {
		return ErrOpenWrtWatch
	}
	defer lease.Close()
	if err := unix.Flock(int(lease.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return ErrOpenWrtWatch
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var last, lastHealth string
	var observeAt time.Time
	for ctx.Err() == nil {
		now := time.Now()
		plan, err := recoverOpenWrtFW4(ctx, boot, now)
		if err == nil {
			last = ""
			if plan != "" {
				report("restored unconfirmed OpenWrt fw4 batch " + plan)
			}
		} else if !errors.Is(err, ErrJournalBusy) && err.Error() != last {
			last = err.Error()
			report(last)
		}
		if !now.Before(observeAt) {
			observeAt = now.Add(openWrtHealthInterval)
			health, err := observeVerifiedOpenWrtFW4(ctx)
			if err == nil && health != lastHealth {
				lastHealth = health
				if health != "" {
					report(health)
				}
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
	return nil
}

// observeVerifiedOpenWrtFW4 retains the historical installation result and
// checks the current netifd binding, declaration and live fw4 rules.
func observeVerifiedOpenWrtFW4(ctx context.Context) (string, error) {
	j, err := openNodeJournal(openWrtFW4JournalDir)
	if err != nil {
		return "", err
	}
	policy, policyErr := readOpenWrtPolicyRecord(j)
	if policyErr != nil {
		j.close()
		return "", policyErr
	}
	if policy.Phase != "" && policy.Phase != "restored" {
		j.close()
		return observeOpenWrtPolicyHealth(ctx, policy)
	}
	routed, err := readOpenWrtRoutedRecord(j)
	j.close()
	if err != nil {
		return "", err
	}
	if routed.Phase != "" && routed.Phase != "restored" {
		return observeOpenWrtRoutedHealth(ctx, routed)
	}
	current, err := readVerifiedOpenWrtFW4()
	if err != nil || current.Result == nil {
		return "", err
	}
	check, stop := context.WithTimeout(ctx, 3*time.Second)
	defer stop()
	_, err = openwrt.ObserveInstalledFW4Block(check, current.Change.Plan)
	latest, readErr := readVerifiedOpenWrtFW4()
	if readErr != nil || latest.Result == nil || latest.Permit != current.Permit || *latest.Result != *current.Result {
		return "", readErr
	}
	health := "native state unknown"
	switch {
	case err == nil:
		health = "native binding and rules verified"
	case errors.Is(err, openwrt.ErrFW4BindingConflict):
		health = openwrt.ErrFW4BindingConflict.Error()
	case errors.Is(err, openwrt.ErrFW4DeclarationConflict):
		health = openwrt.ErrFW4DeclarationConflict.Error()
	case errors.Is(err, openwrt.ErrFW4Readback):
		health = openwrt.ErrFW4Readback.Error()
	}
	return "OpenWrt installation " + current.Permit.ReleaseWorkID + ": " + health, nil
}

func readVerifiedOpenWrtFW4() (openWrtBlockRecord, error) {
	var current openWrtBlockRecord
	j, err := openNodeJournal(openWrtFW4JournalDir)
	if err != nil {
		return current, err
	}
	defer j.close()
	found, err := j.readRecord(openWrtFW4Record, openWrtFW4RecordLimit, &current)
	if err != nil || found && !current.valid() {
		return openWrtBlockRecord{}, ErrJournal
	}
	if !found || current.Phase != "verified" {
		return openWrtBlockRecord{}, nil
	}
	return current, nil
}

func recoverOpenWrtFW4(ctx context.Context, boot string, now time.Time) (string, error) {
	j, err := openNodeJournal(openWrtFW4JournalDir)
	if err != nil {
		return "", err
	}
	defer j.close()
	policy, err := readOpenWrtPolicyRecord(j)
	if err != nil {
		return "", err
	}
	if policy.Phase != "" && policy.Phase != "restored" {
		if policy.Phase != "restoring" && (policy.Phase != "activating" || policy.BootID == boot && !now.Before(policy.PreparedAt) && now.Before(policy.Deadline)) {
			return "", nil
		}
		recovery, stop := context.WithTimeout(ctx, 20*time.Second)
		defer stop()
		if err := restoreOpenWrtPolicy(recovery, j, policy); err != nil {
			return "", err
		}
		return policy.Permit.PlanHash, nil
	}
	routed, err := readOpenWrtRoutedRecord(j)
	if err != nil {
		return "", err
	}
	if routed.Phase != "" && routed.Phase != "restored" {
		if routed.Phase != "restoring" && (routed.Phase != "activating" ||
			routed.BootID == boot && !now.Before(routed.PreparedAt) && now.Before(routed.Deadline)) {
			return "", nil
		}
		recovery, stop := context.WithTimeout(ctx, 20*time.Second)
		defer stop()
		if err := restoreOpenWrtRouted(recovery, j, routed); err != nil {
			return "", err
		}
		return routed.Permit.PlanHash, nil
	}
	var r openWrtBlockRecord
	found, err := j.readRecord(openWrtFW4Record, openWrtFW4RecordLimit, &r)
	if err != nil || found && !r.valid() {
		return "", ErrJournal
	}
	if !found || r.Phase != "restoring" && r.Phase != "activating" ||
		r.Phase == "activating" && r.BootID == boot && !now.Before(r.PreparedAt) && now.Before(r.Deadline) {
		return "", nil
	}
	recovery, stop := context.WithTimeout(ctx, 20*time.Second)
	defer stop()
	if err := restoreOpenWrtBlock(recovery, j, r); err != nil {
		return "", err
	}
	return r.Permit.PlanHash, nil
}

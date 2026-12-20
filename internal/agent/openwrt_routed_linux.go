//go:build linux

package agent

import (
	"context"
	"errors"
	"os"
	"reflect"
	"time"

	"github.com/google/uuid"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
)

const openWrtRoutedRecordName = "routed.json"
const openWrtRoutedJournalVersion = "switchyard.openwrt-routed-journal.v1"

type OpenWrtRoutedAssignment struct {
	AuthorityID         string `json:"-"`
	AuthorityGeneration uint64 `json:"-"`
	Permit              domain.InitialBlockPermit
	Plan                compiler.OpenWrtRoutedNativePlan
	Predecessor         domain.SignedOpenWrtBlockInstallation
}

type OpenWrtRoutedResult struct {
	OperationID      string                                   `json:"operationId"`
	PlanHash         string                                   `json:"planHash"`
	WorkID           string                                   `json:"workId"`
	TargetRevision   uint64                                   `json:"targetRevision"`
	Rules            openwrt.FW4RoutedInstallationObservation `json:"rules"`
	RoutingDigest    string                                   `json:"routingSha256"`
	ReplyDigest      string                                   `json:"replySha256"`
	ManagementDigest string                                   `json:"managementPathSha256"`
}

type openWrtRoutedRecord struct {
	Version             string                          `json:"schemaVersion"`
	AuthorityID         string                          `json:"authorityId,omitempty"`
	AuthorityGeneration uint64                          `json:"authorityGeneration,omitempty"`
	Phase               string                          `json:"phase"`
	Permit              domain.InitialBlockPermit       `json:"permit"`
	Preparation         domain.OpenWrtRoutedPreparation `json:"preparation"`
	Lease               openwrt.RoutedLease             `json:"lease"`
	Management          string                          `json:"managementPathSha256"`
	BootID              string                          `json:"bootId"`
	PreparedAt          time.Time                       `json:"preparedAt"`
	Deadline            time.Time                       `json:"deadline"`
	Result              *OpenWrtRoutedResult            `json:"result,omitempty"`
}

func validOpenWrtRoutedPermit(p domain.InitialBlockPermit, preparation domain.OpenWrtRoutedPreparation) (time.Time, bool) {
	expiry, err := time.Parse(time.RFC3339, p.ExpiresAt)
	return expiry, err == nil && expiry.UTC().Format(time.RFC3339) == p.ExpiresAt && p.Platform == domain.InitialBlockOpenWrtRouted &&
		p.TenantID != "" && p.NodeID != "" && p.NamespaceID != "" && p.Epoch != "" && p.OperationID != "" && p.ReleaseResourceID != "" && p.ReleaseWorkID != "" &&
		p.PreviousRevision > 0 && p.TargetRevision > p.PreviousRevision && p.TargetRevision-p.PreviousRevision == 1 && p.InputGeneration > 0 &&
		validJournalDigest(p.PlanHash) && validJournalDigest(p.ArtifactDigest) && preparation.Program.Lease.LeaseID == p.LeaseID &&
		compiler.ValidOpenWrtRoutedPreparation(preparation)
}

func (r openWrtRoutedRecord) valid() bool {
	expiry, ok := validOpenWrtRoutedPermit(r.Permit, r.Preparation)
	if !ok || r.Version != openWrtRoutedJournalVersion || r.Lease.Forward != r.Preparation.Program.Lease ||
		r.Lease.Reply == nil || !validJournalDigest(r.Management) || uuid.Validate(r.BootID) != nil || r.PreparedAt.IsZero() ||
		!r.Deadline.After(r.PreparedAt) || r.Deadline.Sub(r.PreparedAt) > openWrtConfirmationWindow || r.Deadline.After(expiry) {
		return false
	}
	switch r.Phase {
	case "activating", "restoring", "restored", "conflict":
		return r.Result == nil
	case "verified":
		x := r.Result
		return x != nil && *x == r.result(x.Rules) && validJournalDigest(x.Rules.ForwardDigest) && validJournalDigest(x.Rules.ClassifierDigest) &&
			x.Rules.DefinitionsDigest == r.Preparation.CandidateDefinitionsDigest && x.Rules.ForwardJumpDigest == r.Preparation.Expected.JumpDigest &&
			x.Rules.ClassifierJumpDigest == r.Preparation.ClassifierJumpDigest
	}
	return false
}

func (r openWrtRoutedRecord) result(rules openwrt.FW4RoutedInstallationObservation) OpenWrtRoutedResult {
	return OpenWrtRoutedResult{OperationID: r.Permit.OperationID, PlanHash: r.Permit.PlanHash, WorkID: r.Permit.ReleaseWorkID,
		TargetRevision: r.Permit.TargetRevision, Rules: rules, RoutingDigest: r.Preparation.RoutingDigest, ReplyDigest: r.Preparation.ReplyDigest,
		ManagementDigest: r.Management}
}

func (r openWrtRoutedRecord) save(j *nodeJournal) error {
	if !r.valid() {
		return ErrJournal
	}
	return j.writeRecord(openWrtRoutedRecordName, openWrtFW4RecordLimit, r)
}

func readOpenWrtRoutedRecord(j *nodeJournal) (openWrtRoutedRecord, error) {
	var r openWrtRoutedRecord
	found, err := j.readRecord(openWrtRoutedRecordName, openWrtFW4RecordLimit, &r)
	if err != nil || found && !r.valid() {
		return openWrtRoutedRecord{}, ErrJournal
	}
	return r, nil
}

func ApplyOpenWrtRouted(ctx context.Context, management openwrt.ManagementPath, lease openwrt.RoutedLease,
	authorize func(context.Context) (OpenWrtRoutedAssignment, error),
) (OpenWrtRoutedResult, error) {
	var empty OpenWrtRoutedResult
	if ctx == nil || authorize == nil || os.Geteuid() != 0 {
		return empty, ErrOpenWrtOperation
	}
	a, err := authorize(ctx)
	if err != nil {
		return empty, err
	}
	p, capability := a.Permit, a.Plan.Capability
	preparation := capability.Preparation
	expiry, ok := validOpenWrtRoutedPermit(p, preparation)
	if !ok || !time.Now().Before(expiry) || lease.Forward != preparation.Program.Lease || lease.Reply == nil ||
		capability.OwnerTenant != p.TenantID || capability.NodeID != p.NodeID || capability.NamespaceID != p.NamespaceID {
		return empty, ErrOpenWrtOperation
	}
	if err := checkAuthorityPosition(a.AuthorityID, p.Epoch, a.AuthorityGeneration); err != nil {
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
	r, err := readOpenWrtRoutedRecord(j)
	if err != nil {
		return empty, err
	}
	var block openWrtBlockRecord
	found, err := j.readRecord(openWrtFW4Record, openWrtFW4RecordLimit, &block)
	if err != nil || !found || !block.valid() {
		return empty, ErrJournal
	}
	base := compiler.OpenWrtRoutedBlockingBase(preparation)
	base.PreviousReceiptDigest = capability.PreviousReceiptDigest
	if !block.Change.Plan.NeutralClassifier || !block.matchesOpenWrtPredecessor(OpenWrtBlockAssignment{
		AuthorityID: a.AuthorityID, AuthorityGeneration: a.AuthorityGeneration, Permit: p, Plan: base, Predecessor: &a.Predecessor,
	}) {
		return empty, ErrOpenWrtOperation
	}
	verify := func(ctx context.Context) error {
		latest, err := authorize(ctx)
		if err != nil || !reflect.DeepEqual(a, latest) || !time.Now().Before(expiry) {
			return errors.Join(ErrOpenWrtOperation, err)
		}
		return nil
	}
	if r.Phase == "verified" {
		sameAuthority := r.AuthorityID == "" && a.AuthorityID == "" || r.AuthorityID == a.AuthorityID
		if !sameAuthority || r.Permit != p || !reflect.DeepEqual(r.Preparation, preparation) || !reflect.DeepEqual(r.Lease, lease) {
			return empty, ErrOpenWrtOperation
		}
		rules, err := openwrt.ObserveFW4RoutedTransition(ctx, preparation, lease)
		if err != nil || rules != r.Result.Rules {
			return empty, errors.Join(openwrt.ErrFW4RoutedReadback, err)
		}
		if err := verifyOpenWrtRoutedManagement(ctx, management, preparation, r.Management); err != nil {
			return empty, err
		}
		return *r.Result, verify(ctx)
	}
	if r.Phase != "" && r.Phase != "restored" {
		return empty, ErrOpenWrtOperation
	}
	if err := requireOpenWrtWatch(j); err != nil {
		return empty, err
	}
	if _, err := openwrt.ObserveInstalledFW4Block(ctx, block.Change.Plan); err != nil {
		return empty, err
	}
	if err := verifyOpenWrtRoutedManagement(ctx, management, preparation, block.Management); err != nil {
		return empty, err
	}
	boot, err := openWrtBootID()
	if err != nil {
		return empty, err
	}
	now := time.Now().UTC()
	if !now.Before(expiry) {
		return empty, ErrOpenWrtDeadline
	}
	deadline := now.Add(openWrtConfirmationWindow)
	if expiry.Before(deadline) {
		deadline = expiry
	}
	r = openWrtRoutedRecord{Version: openWrtRoutedJournalVersion, AuthorityID: a.AuthorityID, AuthorityGeneration: a.AuthorityGeneration,
		Phase: "activating", Permit: p, Preparation: preparation,
		Lease: lease, Management: block.Management, BootID: boot, PreparedAt: now, Deadline: deadline}
	if err := r.save(j); err != nil {
		return empty, err
	}
	apply, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	rules, err := openwrt.ActivateFW4Routed(apply, preparation, lease, func() error { return verify(apply) })
	if err == nil {
		err = verifyOpenWrtRoutedManagement(apply, management, preparation, r.Management)
	}
	if err == nil {
		err = verify(apply)
	}
	if err == nil {
		err = errors.Join(apply.Err(), requireOpenWrtWatch(j))
	}
	if err == nil && !time.Now().Before(deadline) {
		err = ErrOpenWrtDeadline
	}
	if err == nil {
		result := r.result(rules)
		verified := r
		verified.Phase, verified.Result = "verified", &result
		if err = verified.save(j); err == nil {
			if verified.AuthorityID != "" {
				if err := recordAuthorityPosition(verified.AuthorityID, p.Epoch, verified.AuthorityGeneration); err != nil {
					return empty, err
				}
			}
			return result, nil
		}
	}
	recovery, stop := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer stop()
	return empty, errors.Join(err, restoreOpenWrtRouted(recovery, j, r))
}

func verifyOpenWrtRoutedManagement(ctx context.Context, management openwrt.ManagementPath, p domain.OpenWrtRoutedPreparation, expected string) error {
	for _, device := range []string{p.Program.Ingress, p.Program.Egress} {
		path, err := openwrt.ObserveManagementPath(ctx, management, device)
		if err != nil || path != expected {
			return errors.Join(openwrt.ErrManagementPath, err)
		}
	}
	return nil
}

func restoreOpenWrtRouted(ctx context.Context, j *nodeJournal, r openWrtRoutedRecord) error {
	r.Phase = "restoring"
	if err := r.save(j); err != nil {
		return err
	}
	err := openwrt.RestoreFW4Routed(ctx, r.Preparation)
	if errors.Is(err, openwrt.ErrFW4FragmentConflict) {
		recordExternalConflict()
		r.Phase = "conflict"
		return errors.Join(err, r.save(j))
	}
	if err != nil {
		return err
	}
	r.Phase = "restored"
	return r.save(j)
}

func observeOpenWrtRoutedHealth(ctx context.Context, r openWrtRoutedRecord) (string, error) {
	label := "OpenWrt routed installation " + r.Permit.ReleaseWorkID + ": "
	if r.Phase == "conflict" {
		return label + openwrt.ErrFW4FragmentConflict.Error(), nil
	}
	if r.Phase != "verified" {
		return "", nil
	}
	check, stop := context.WithTimeout(ctx, 6*time.Second)
	defer stop()
	rules, observeErr := openwrt.ObserveFW4RoutedTransition(check, r.Preparation, r.Lease)
	j, err := openNodeJournal(openWrtFW4JournalDir)
	if err != nil {
		return "", err
	}
	defer j.close()
	latest, err := readOpenWrtRoutedRecord(j)
	if err != nil || !reflect.DeepEqual(latest, r) {
		return "", err
	}
	if observeErr != nil {
		return label + observeErr.Error(), nil
	}
	if rules != r.Result.Rules {
		return label + openwrt.ErrFW4RoutedReadback.Error(), nil
	}
	return label + "native routing and rules verified", nil
}

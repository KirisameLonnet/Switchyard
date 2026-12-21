//go:build linux

package agent

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"reflect"
	"time"

	"github.com/google/uuid"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
)

const openWrtPolicyRecordName = "policy.json"

type OpenWrtPolicyAssignment struct {
	AuthorityID         string `json:"-"`
	AuthorityGeneration uint64 `json:"-"`
	Permit              domain.InitialBlockPermit
	Plan                compiler.OpenWrtPolicyCapabilities
}

type openWrtPolicyRecord struct {
	Version             string                             `json:"schemaVersion"`
	AuthorityID         string                             `json:"authorityId,omitempty"`
	AuthorityGeneration uint64                             `json:"authorityGeneration,omitempty"`
	Phase               string                             `json:"phase"`
	Permit              domain.InitialBlockPermit          `json:"permit"`
	Plan                compiler.OpenWrtPolicyCapabilities `json:"plan"`
	Management          string                             `json:"managementPathSha256"`
	BootID              string                             `json:"bootId"`
	PreparedAt          time.Time                          `json:"preparedAt"`
	Deadline            time.Time                          `json:"deadline"`
	Result              *OpenWrtRoutedResult               `json:"result,omitempty"`
	Previous            *openWrtPolicyRecord               `json:"previous,omitempty"`
	Stage               *openWrtPolicyStage                `json:"stage,omitempty"`
}

func validOpenWrtPolicyPermit(p domain.InitialBlockPermit, c compiler.OpenWrtPolicyCapabilities, staged bool) (time.Time, bool) {
	expiry, err := time.Parse(time.RFC3339, p.ExpiresAt)
	return expiry, err == nil && expiry.UTC().Format(time.RFC3339) == p.ExpiresAt && p.Platform == domain.InitialBlockOpenWrtPolicy &&
		p.TenantID == c.Model.OwnerTenant && p.NodeID == c.Model.NodeID && p.NamespaceID == c.Model.NamespaceID && p.LeaseID == c.Model.Lease.LeaseID &&
		p.OperationID != "" && p.Epoch != "" && p.ReleaseResourceID != "" && p.ReleaseWorkID != "" && p.InputGeneration > 0 &&
		p.TargetRevision > p.PreviousRevision && (staged || p.TargetRevision-p.PreviousRevision == 1) &&
		validJournalDigest(p.PlanHash) && validJournalDigest(p.ArtifactDigest) &&
		c.Model.RemovalOf == c.Preparation.Candidate.Program.RemovalOf && (c.Model.RemovalOf == "" || p.PreviousRevision != 0) &&
		compiler.ValidOpenWrtPolicyPreparation(c.Preparation)
}

func (r openWrtPolicyRecord) result(rules openwrt.FW4RoutedInstallationObservation) OpenWrtRoutedResult {
	return OpenWrtRoutedResult{OperationID: r.Permit.OperationID, PlanHash: r.Permit.PlanHash, WorkID: r.Permit.ReleaseWorkID, TargetRevision: r.Permit.TargetRevision,
		Rules: rules, RoutingDigest: r.Plan.Preparation.RoutingDigest, ReplyDigest: r.Plan.Preparation.RoutingDigest, ManagementDigest: r.Management}
}
func (r openWrtPolicyRecord) valid() bool {
	expiry, ok := validOpenWrtPolicyPermit(r.Permit, r.Plan, r.Stage != nil)
	if !ok || r.Version != "switchyard.openwrt-policy-journal.v2" || !validJournalDigest(r.Management) || uuid.Validate(r.BootID) != nil || r.PreparedAt.IsZero() ||
		!r.Deadline.After(r.PreparedAt) || r.Deadline.Sub(r.PreparedAt) > openWrtConfirmationWindow || r.Deadline.After(expiry) || !r.validStage() {
		return false
	}
	if r.Previous != nil && (r.Previous.Previous != nil || !r.Previous.valid() || r.Previous.Phase != "verified" || !r.succeedsPersisted(*r.Previous)) {
		return false
	}
	switch r.Phase {
	case "activating", "restoring", "restored", "conflict":
		return r.Result == nil
	case "verified":
		return r.Previous == nil && r.Result != nil && *r.Result == r.result(r.Result.Rules) &&
			validJournalDigest(r.Result.Rules.ForwardDigest) && validJournalDigest(r.Result.Rules.ClassifierDigest) &&
			r.Result.Rules.DefinitionsDigest == r.Plan.Preparation.CandidateDefinitionsDigest && r.Result.Rules.ForwardJumpDigest == r.Plan.Preparation.Expected.JumpDigest &&
			r.Result.Rules.ClassifierJumpDigest == r.Plan.Preparation.ClassifierJumpDigest
	}
	return false
}
func (r openWrtPolicyRecord) succeeds(old openWrtPolicyRecord) bool {
	if checkAuthorityPosition(r.AuthorityID, r.Permit.Epoch, r.AuthorityGeneration) != nil {
		return false
	}
	return r.succeedsWithHandover(old, authorityHandover(r.AuthorityID, old.AuthorityID, r.Permit.Epoch, r.AuthorityGeneration))
}

func (r openWrtPolicyRecord) succeedsPersisted(old openWrtPolicyRecord) bool {
	return r.succeedsWithHandover(old, storedAuthorityHandover(r.AuthorityID, old.AuthorityID))
}

func (r openWrtPolicyRecord) succeedsWithHandover(old openWrtPolicyRecord, handover bool) bool {
	p, q := r.Permit, old.Permit
	b := r.Plan.Preparation
	if !reflect.DeepEqual(b.Candidate.PreviousDNS, old.Plan.Preparation.Candidate.Program.DNS) {
		return false
	}
	if b.Candidate.Program.RemovalOf != "" && (len(old.Plan.Preparation.Candidate.Program.Routing.ManagedSources) == 0 ||
		b.Candidate.Program.RemovalOf != compiler.OpenWrtPolicyProgramDigest(old.Plan.Preparation.Candidate.Program)) {
		return false
	}
	sameRelease := (r.Stage == nil) == (old.Stage == nil) && p.ReleaseResourceID == q.ReleaseResourceID && p.PreviousRevision == q.TargetRevision
	fromLocal := r.Stage != nil && r.Stage.Permit.Assignment.Fence == 1 && p.PreviousRevision == 0 &&
		r.Plan.MeshLocalNeutral != nil && matchesLocalOpenWrtCheckpoint(old, *r.Plan.MeshLocalNeutral, r.Plan.MeshLocalActive)
	sameAuthority := p.Epoch == q.Epoch &&
		(r.AuthorityID == "" && old.AuthorityID == "" || r.AuthorityID == old.AuthorityID)
	if old.Phase != "verified" || old.Result == nil || p.TenantID != q.TenantID || p.NodeID != q.NodeID || p.NamespaceID != q.NamespaceID ||
		p.LeaseID != q.LeaseID || (!sameRelease && !fromLocal) || (!sameAuthority && !handover) || r.Management != old.Management {
		return false
	}
	rules := old.Result.Rules
	if r.Plan.PFRetirement != nil {
		var found bool
		rules, found = matchOpenWrtRetirementPredecessor(old, r.Plan.PFRetirement)
		if !found || !sameRelease || r.Stage == nil || b.Expected.JumpDigest != rules.ForwardJumpDigest || b.ClassifierJumpDigest != rules.ClassifierJumpDigest {
			return false
		}
	}
	return b.Expected.DefinitionsDigest == rules.DefinitionsDigest && b.PriorForwardDigest == rules.ForwardDigest && b.PriorClassifierDigest == rules.ClassifierDigest
}

func matchesLocalOpenWrtCheckpoint(old openWrtPolicyRecord, proof domain.SignedOpenWrtRoutedInstallation, local *domain.OpenWrtPolicyCandidate) bool {
	i := proof.Installation
	if old.Phase != "verified" || old.Stage != nil || old.Result == nil || old.Permit != i.Permit ||
		local == nil && old.Plan.Model.RemovalOf == "" ||
		local != nil && (old.Plan.Model.RemovalOf != "" || !reflect.DeepEqual(old.Plan.Preparation.Candidate, *local)) {
		return false
	}
	rules := old.Result.Rules
	return i.SchemaVersion == domain.OpenWrtPolicyReceiptVersion && i.ManagementDigest == old.Management &&
		i.ForwardDigest == rules.ForwardDigest && i.ClassifierDigest == rules.ClassifierDigest && i.DefinitionsDigest == rules.DefinitionsDigest &&
		i.ForwardJumpDigest == rules.ForwardJumpDigest && i.ClassifierJumpDigest == rules.ClassifierJumpDigest &&
		i.RoutingDigest == old.Result.RoutingDigest && i.ReplyDigest == old.Result.ReplyDigest
}

func verifyLocalOpenWrtCheckpoint(ctx context.Context, old openWrtPolicyRecord, proof domain.SignedOpenWrtRoutedInstallation,
	local *domain.OpenWrtPolicyCandidate, signer domain.NodeRecoverySigner,
) error {
	if !matchesLocalOpenWrtCheckpoint(old, proof, local) || proof.Verify(proof.Installation.AuthorityID, signer) != nil {
		return domain.ErrOpenWrtRoutedReceipt
	}
	readback, err := openwrt.ObservePolicyTransition(ctx, old.Plan.Preparation)
	if err != nil || readback != old.Result.Rules {
		return errors.Join(openwrt.ErrFW4RoutedReadback, err)
	}
	return nil
}
func (r openWrtPolicyRecord) save(j *nodeJournal) error {
	if !r.valid() {
		return ErrJournal
	}
	return j.writeRecord(openWrtPolicyRecordName, openWrtFW4RecordLimit, r)
}
func readOpenWrtPolicyRecord(j *nodeJournal) (openWrtPolicyRecord, error) {
	var r openWrtPolicyRecord
	found, err := j.readRecord(openWrtPolicyRecordName, openWrtFW4RecordLimit, &r)
	if err != nil || found && !r.valid() {
		return openWrtPolicyRecord{}, ErrJournal
	}
	return r, nil
}

func verifyOpenWrtPolicyManagement(ctx context.Context, m openwrt.ManagementPath, p domain.OpenWrtPolicyPreparation, expected string) (string, error) {
	devices := map[string]bool{}
	for _, s := range p.Candidate.Program.Routing.ManagedSources {
		devices[s.Interface] = true
	}
	for _, r := range p.Candidate.Program.Routing.Routes {
		devices[r.Egress] = true
	}
	if p.Candidate.Program.RemovalOf != "" && len(devices) == 0 {
		devices[p.Expected.L3Device] = true
	}
	var digest string
	for device := range devices {
		value, err := openwrt.ObserveManagementPath(ctx, m, device)
		if err != nil || expected != "" && value != expected || digest != "" && value != digest {
			return "", errors.Join(openwrt.ErrManagementPath, err)
		}
		digest = value
	}
	if !validJournalDigest(digest) {
		return "", openwrt.ErrManagementPath
	}
	return digest, nil
}

func ApplyOpenWrtPolicy(ctx context.Context, m openwrt.ManagementPath, authorize func(context.Context) (OpenWrtPolicyAssignment, error)) (OpenWrtRoutedResult, error) {
	var empty OpenWrtRoutedResult
	if ctx == nil || authorize == nil || os.Geteuid() != 0 {
		return empty, ErrOpenWrtOperation
	}
	a, err := authorize(ctx)
	if err != nil {
		return empty, err
	}
	expiry, ok := validOpenWrtPolicyPermit(a.Permit, a.Plan, false)
	if !ok || !time.Now().Before(expiry) {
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
	return applyOpenWrtPolicyLocked(ctx, m, a, expiry, authorize, j, nil, nil)
}

func applyOpenWrtPolicyLocked(ctx context.Context, m openwrt.ManagementPath, a OpenWrtPolicyAssignment, expiry time.Time,
	authorize func(context.Context) (OpenWrtPolicyAssignment, error), j *nodeJournal, stage *openWrtPolicyStage, key ed25519.PrivateKey,
) (OpenWrtRoutedResult, error) {
	var empty OpenWrtRoutedResult
	// Modes share one lock and cannot take ownership of each other's lease.
	oldBlock, found, err := func() (openWrtBlockRecord, bool, error) {
		var r openWrtBlockRecord
		found, err := j.readRecord(openWrtFW4Record, openWrtFW4RecordLimit, &r)
		return r, found, err
	}()
	if err != nil || found && (!oldBlock.valid() || oldBlock.Phase != "restored") {
		return empty, ErrOpenWrtOperation
	}
	legacy, err := readOpenWrtRoutedRecord(j)
	if err != nil || legacy.Phase != "" && legacy.Phase != "restored" {
		return empty, ErrOpenWrtOperation
	}
	r, err := readOpenWrtPolicyRecord(j)
	fromLocal := stage != nil && a.Plan.MeshLocalNeutral != nil && matchesLocalOpenWrtCheckpoint(r, *a.Plan.MeshLocalNeutral, a.Plan.MeshLocalActive)
	if err != nil || r.Phase != "" && r.Phase != "restored" && (stage == nil) != (r.Stage == nil) && !fromLocal {
		return empty, errors.Join(ErrOpenWrtOperation, err)
	}
	verify := func(ctx context.Context) error {
		latest, err := authorize(ctx)
		if err != nil || !reflect.DeepEqual(a, latest) || !time.Now().Before(expiry) {
			return errors.Join(ErrOpenWrtOperation, err)
		}
		return nil
	}
	preparation := a.Plan.Preparation
	previousPermit := r.Permit
	previousPermit.OperationID = a.Permit.OperationID
	previousPermit.ExpiresAt = a.Permit.ExpiresAt
	sameAuthority := r.AuthorityID == "" && a.AuthorityID == "" || r.AuthorityID == a.AuthorityID
	if (r.Phase == "verified" || r.Phase == "conflict") && sameAuthority && previousPermit == a.Permit {
		if !reflect.DeepEqual(r.Plan, a.Plan) {
			return empty, ErrOpenWrtOperation
		}
		rules, err := openwrt.ObservePolicyTransition(ctx, preparation)
		if err != nil || r.Result != nil && rules != r.Result.Rules {
			return empty, errors.Join(openwrt.ErrFW4RoutedReadback, err)
		}
		if _, err := verifyOpenWrtPolicyManagement(ctx, m, preparation, r.Management); err != nil {
			return empty, err
		}
		if err := verify(ctx); err != nil {
			return empty, err
		}
		if r.Phase == "conflict" || r.Permit != a.Permit {
			r.Permit = a.Permit
			result := r.result(rules)
			r.Phase = "verified"
			r.Result = &result
			r.Previous = nil
			if stage != nil {
				if err := r.sealStage(*stage, key); err != nil {
					return empty, err
				}
			}
			if err := r.save(j); err != nil {
				return empty, err
			}
		}
		return *r.Result, nil
	}
	if r.Phase != "" && r.Phase != "restored" && r.Phase != "verified" {
		return empty, ErrOpenWrtOperation
	}
	if err := requireOpenWrtWatch(j); err != nil {
		return empty, err
	}
	digest, err := verifyOpenWrtPolicyManagement(ctx, m, preparation, "")
	if err != nil {
		return empty, err
	}
	boot, err := openWrtBootID()
	if err != nil {
		return empty, err
	}
	now := time.Now().UTC()
	deadline := now.Add(openWrtConfirmationWindow)
	if expiry.Before(deadline) {
		deadline = expiry
	}
	authorityID, authorityGeneration := a.AuthorityID, a.AuthorityGeneration
	if stage != nil {
		authorityID, authorityGeneration = stage.Permit.Assignment.AuthorityID, stage.Permit.Assignment.AuthorityGeneration
	}
	next := openWrtPolicyRecord{Version: "switchyard.openwrt-policy-journal.v2", AuthorityID: authorityID, AuthorityGeneration: authorityGeneration,
		Phase: "activating", Permit: a.Permit, Plan: a.Plan,
		Management: digest, BootID: boot, PreparedAt: now, Deadline: deadline, Stage: stage}
	if a.Permit.PreviousRevision != 0 || fromLocal {
		if !next.succeeds(r) {
			return empty, ErrOpenWrtOperation
		}
		next.Previous = &r
	} else if r.Phase == "verified" {
		return empty, ErrOpenWrtOperation
	}
	if err := next.save(j); err != nil {
		return empty, err
	}
	apply, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	rules, err := openwrt.ActivatePolicy(apply, preparation, func() error { return verify(apply) })
	if err == nil {
		_, err = verifyOpenWrtPolicyManagement(apply, m, preparation, digest)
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
		result := next.result(rules)
		complete := next
		complete.Phase = "verified"
		complete.Result = &result
		complete.Previous = nil
		if stage != nil {
			err = complete.sealStage(*stage, key)
		}
		if err == nil {
			err = complete.save(j)
		}
		if err == nil {
			if stage == nil && authorityID != "" {
				if err := recordAuthorityPosition(authorityID, a.Permit.Epoch, authorityGeneration); err != nil {
					return empty, err
				}
			}
			return result, nil
		}
	}
	recovery, stop := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer stop()
	return empty, errors.Join(err, restoreOpenWrtPolicy(recovery, j, next))
}
func restoreOpenWrtPolicy(ctx context.Context, j *nodeJournal, r openWrtPolicyRecord) error {
	r.Phase = "restoring"
	if err := r.save(j); err != nil {
		return err
	}
	err := openwrt.RestorePolicy(ctx, r.Plan.Preparation)
	if errors.Is(err, openwrt.ErrFW4FragmentConflict) {
		recordExternalConflict()
		r.Phase = "conflict"
		return errors.Join(err, r.save(j))
	}
	if err != nil {
		return err
	}
	if r.Previous != nil {
		return r.Previous.save(j)
	}
	r.Phase = "restored"
	return r.save(j)
}
func observeOpenWrtPolicyHealth(ctx context.Context, r openWrtPolicyRecord) (string, error) {
	if r.Phase == "conflict" {
		return "OpenWrt policy: " + openwrt.ErrFW4FragmentConflict.Error(), nil
	}
	if r.Phase != "verified" {
		return "", nil
	}
	check, stop := context.WithTimeout(ctx, 12*time.Second)
	defer stop()
	rules, err := openwrt.ObservePolicyRuntime(check, r.Plan.Preparation)
	j, lockErr := openNodeJournal(openWrtFW4JournalDir)
	if lockErr != nil {
		return "", lockErr
	}
	defer j.close()
	latest, readErr := readOpenWrtPolicyRecord(j)
	if readErr != nil || !reflect.DeepEqual(latest, r) {
		return "", readErr
	}
	if err == nil && rules != r.Result.Rules {
		err = openwrt.ErrFW4RoutedReadback
	}
	if err != nil {
		return "OpenWrt policy " + r.Permit.ReleaseWorkID + ": " + err.Error(), nil
	}
	return "OpenWrt policy " + r.Permit.ReleaseWorkID + ": native routing and rules verified", nil
}

// ObserveConfirmedOpenWrtPolicy compares the installed journal, current
// native state, and the exact previously acknowledged installation.
func ObserveConfirmedOpenWrtPolicy(ctx context.Context, management openwrt.ManagementPath, installed domain.OpenWrtRoutedInstallation) error {
	j, err := openNodeJournalShared(ctx, openWrtFW4JournalDir)
	if err != nil {
		return err
	}
	defer j.close()
	record, err := readOpenWrtPolicyRecord(j)
	if err != nil {
		return err
	}
	if record.Phase != "verified" || record.Permit != installed.Permit {
		return ErrOpenWrtOperation
	}
	rules, err := openwrt.ObservePolicyRuntime(ctx, record.Plan.Preparation)
	if err != nil {
		return err
	}
	if rules != record.Result.Rules || rules.ForwardDigest != installed.ForwardDigest ||
		rules.ClassifierDigest != installed.ClassifierDigest || rules.DefinitionsDigest != installed.DefinitionsDigest ||
		rules.ForwardJumpDigest != installed.ForwardJumpDigest || rules.ClassifierJumpDigest != installed.ClassifierJumpDigest ||
		record.Result.RoutingDigest != installed.RoutingDigest || record.Result.ReplyDigest != installed.ReplyDigest ||
		record.Management != installed.ManagementDigest {
		return openwrt.ErrFW4RoutedReadback
	}
	_, err = verifyOpenWrtPolicyManagement(ctx, management, record.Plan.Preparation, record.Management)
	return err
}

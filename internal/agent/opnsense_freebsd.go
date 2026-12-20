//go:build freebsd

package agent

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

var ErrOPNsenseNode = errors.New("OPNsense node installation requires current authorization and a verified native state")

const opnsenseJournalName = "opnsense-gateway.json"
const opnsenseJournalSchema = "switchyard.node-opnsense-gateway.v1"
const opnsenseJournalLimit = 384 << 10

type OPNsenseAssignment struct {
	Policy                       *domain.OPNsensePolicyPreparation
	AuthorityID                  string `json:"-"`
	stageTakeover                *domain.SignedRouteTakeover
	stageRouteAssignment         domain.RouteStageAssignment
	stageRecoverySigner          domain.NodeRecoverySigner
	UnconfirmedInitial           bool
	StageStepID                  string
	StageAssignmentFence         uint64
	StagePredecessorNativeDigest string `json:"stagePredecessorNativeSha256,omitempty"`
	Permit                       domain.OPNsensePlanPermit
	Rules                        []domain.OPNsenseRuleEvidence
	ReturnRoutes                 []domain.OPNsenseReturnRoute
	Ingress                      []opnsense.IngressIdentity
	DataDevices                  map[string]bool
}

type OPNsenseInstallResult struct {
	ObservedAt     time.Time `json:"-"`
	PlanHash       string    `json:"planHash"`
	TargetRevision uint64    `json:"targetRevision"`
	OperationID    string    `json:"operationId"`
	NodeFence      uint64    `json:"nodeFence"`
	RulesDigest    string    `json:"activeRulesSha256"`
	Management     string    `json:"managementPathSha256"`
}

type opnsenseJournalRecord struct {
	Schema               string                    `json:"schemaVersion"`
	AuthorityID          string                    `json:"authorityId,omitempty"`
	Phase                string                    `json:"phase"`
	Permit               domain.OPNsensePlanPermit `json:"permit"`
	StageStepID          string                    `json:"stageStepId,omitempty"`
	StageAssignmentFence uint64                    `json:"stageAssignmentFence,omitempty"`
	Candidate            string                    `json:"candidateRulesSha256"`
	Path                 string                    `json:"managementPathSha256"`
	Result               *OPNsenseInstallResult    `json:"result,omitempty"`
	Recovery             *opnsenseRecovery         `json:"recovery,omitempty"`
}

func (r opnsenseJournalRecord) valid() bool {
	if r.Schema != opnsenseJournalSchema || r.Permit.NodeFence == 0 || r.Permit.OperationID == "" ||
		!validJournalDigest(r.Permit.PlanHash) || !validJournalDigest(r.Candidate) || !validJournalDigest(r.Path) ||
		r.StageStepID != "" && !validJournalDigest(r.StageStepID) ||
		r.StageAssignmentFence != 0 && (r.StageStepID == "" || r.StageAssignmentFence <= 1) ||
		r.Recovery != nil && (!r.Recovery.valid(r.Permit) || r.StageStepID == "" && len(r.Recovery.ReturnRoutes) != 0) {
		return false
	}
	switch r.Phase {
	case "prepared", "activating", "restoring", "restored", "conflict":
		return r.Result == nil
	case "verified":
		return r.Result != nil && r.Result.PlanHash == r.Permit.PlanHash && r.Result.TargetRevision == r.Permit.TargetRevision &&
			r.Result.OperationID == r.Permit.OperationID && r.Result.NodeFence == r.Permit.NodeFence &&
			r.Result.Management == r.Path && validJournalDigest(r.Result.RulesDigest)
	}
	return false
}

func (r opnsenseJournalRecord) save(journal *nodeJournal) error {
	if !r.valid() {
		return ErrOPNsenseNode
	}
	return journal.writeRecord(opnsenseJournalName, opnsenseJournalLimit, r)
}

// ApplyOPNsenseGateway installs or advances the scoped gateway-only transaction.
// A successor revision requires the durable verified record of the exact prior
// target revision; authority takeover uses a separate handshake.
func ApplyOPNsenseGateway(ctx context.Context, management opnsense.ManagementPath,
	authorize func(context.Context) (OPNsenseAssignment, error)) (OPNsenseInstallResult, error) {
	var empty OPNsenseInstallResult
	if ctx == nil || authorize == nil {
		return empty, ErrOPNsenseNode
	}
	assignment, err := authorize(ctx)
	if err != nil {
		return empty, err
	}
	if assignment.Policy != nil {
		return ApplyOPNsensePolicy(ctx, management, authorize)
	}
	p := assignment.Permit
	expiry, err := time.Parse(time.RFC3339, p.ExpiresAt)
	if err != nil || !time.Now().Before(expiry) || p.TargetRevision == 0 || p.TargetRevision <= p.ExpectedCurrentRevision ||
		len(assignment.Rules) == 0 {
		return empty, ErrOPNsenseNode
	}
	if err := opnsense.CheckGatewayMutationSupport(ctx); err != nil {
		return empty, err
	}
	if err := ensureOPNsenseJournalDirectory(); err != nil {
		return empty, err
	}
	journal, err := openNodeJournal(opnsense.GatewayJournalDirectory)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	return applyOPNsenseGatewayLocked(ctx, journal, management, assignment, expiry, authorize)
}

func applyOPNsenseGatewayLocked(ctx context.Context, journal *nodeJournal, management opnsense.ManagementPath,
	assignment OPNsenseAssignment, expiry time.Time, authorize func(context.Context) (OPNsenseAssignment, error),
) (OPNsenseInstallResult, error) {
	var empty OPNsenseInstallResult
	// The recovery service checks the policy journal before the gateway
	// journal. Both gateway entry points must share this exclusion.
	policy, err := readOPNsensePolicy(journal)
	if err != nil || policy.Phase != "" && policy.Phase != "restored" {
		return empty, errors.Join(ErrOPNsenseNode, err)
	}
	p := assignment.Permit
	if err := checkAuthorityPosition(assignment.AuthorityID, p.AuthorityEpoch, p.AuthorityGeneration); err != nil {
		return empty, errors.Join(ErrOPNsenseNode, err)
	}
	verifyAssignment := func() error {
		current, err := authorize(ctx)
		if err != nil || !time.Now().Before(expiry) || !reflect.DeepEqual(current, assignment) {
			return errors.Join(ErrOPNsenseNode, err)
		}
		return nil
	}
	var record opnsenseJournalRecord
	found, err := journal.readRecord(opnsenseJournalName, opnsenseJournalLimit, &record)
	if err != nil || found && (!record.valid() || record.StageStepID != assignment.StageStepID) ||
		!found && (!assignment.UnconfirmedInitial || p.ExpectedCurrentRevision != 0) {
		return empty, ErrOPNsenseNode
	}
	if record.Phase == "conflict" {
		return empty, opnsense.ErrGatewayConflict
	}
	if record.Phase != "verified" {
		if err := requireOPNsenseWatch(journal); err != nil {
			return empty, err
		}
	}
	advancing := false
	sameRecordAuthority := record.AuthorityID == "" && assignment.AuthorityID == "" || record.AuthorityID == assignment.AuthorityID
	if found && !reflect.DeepEqual(record.Permit, p) {
		switch {
		case record.Phase == "verified" && sameRecordAuthority && opnsensePermitRenewed(record.Permit, p):
			return renewVerifiedOPNsenseGateway(ctx, journal, record, assignment, management, expiry, verifyAssignment)
		case record.Phase == "verified" && advancingOPNsenseRevision(record, assignment):
			// A successor revision mutates native state again, so it needs the
			// same local recovery service as a first installation. The prior
			// verified gateways are the pre-state this batch restores.
			if err := requireOPNsenseWatch(journal); err != nil {
				return empty, err
			}
			advancing = true
		case record.Phase == "restored" && assignment.StageStepID != "" && sameRecordAuthority && opnsensePermitRenewed(record.Permit, p):
			// A staged retry starts again from the restored native state,
			// with fresh preflight and management observations.
			advancing = true
		case record.Phase == "verified" || record.Phase == "restoring" || !sameRecordAuthority || !opnsensePermitRenewed(record.Permit, p):
			return empty, ErrOPNsenseNode
		default:
			if err := verifyAssignment(); err != nil {
				return empty, err
			}
			record.Permit = p
			switch record.Phase {
			case "prepared", "restored":
				record.Phase = "prepared"
				record.Recovery = newOPNsenseRecovery(assignment, time.Now().UTC(), expiry)
			case "activating":
				if record.Recovery != nil && expiry.Before(record.Recovery.Deadline) {
					record.Recovery.Deadline = expiry
				}
			}
			if err := record.save(journal); err != nil {
				return empty, err
			}
		}
	}
	if !found || advancing {
		prepared, err := opnsense.PrepareGatewayBatch(ctx, assignment.Rules)
		if err != nil {
			return empty, err
		}
		if err := opnsense.VerifyIngressBoundary(ctx, assignment.Ingress, assignment.Rules); err != nil {
			return empty, err
		}
		if _, err := opnsense.CheckGatewayStates(ctx, assignment.Rules); err != nil {
			return empty, err
		}
		path, err := opnsense.ObserveManagementPath(ctx, management, assignment.DataDevices)
		if err != nil {
			return empty, err
		}
		if err := verifyAssignment(); err != nil {
			return empty, err
		}
		record = opnsenseJournalRecord{Schema: opnsenseJournalSchema, AuthorityID: assignment.AuthorityID, Phase: "prepared", Permit: p,
			StageStepID: assignment.StageStepID, StageAssignmentFence: assignment.StageAssignmentFence, Candidate: prepared.CandidateDigest, Path: path,
			Recovery: newOPNsenseRecovery(assignment, time.Now().UTC(), expiry)}
		if err := record.save(journal); err != nil {
			return empty, err
		}
	}
	if found && record.Recovery == nil && record.Phase != "verified" && record.Phase != "restored" {
		if err := verifyAssignment(); err != nil {
			return empty, err
		}
		record.Recovery = newOPNsenseRecovery(assignment, time.Now().UTC(), expiry)
		if err := record.save(journal); err != nil {
			return empty, err
		}
	}
	// Older staged checkpoints could prepare a batch without saving the
	// authorized return. Bind it durably before any native write can resume.
	if record.Recovery != nil && record.Phase != "verified" && !slices.Equal(record.Recovery.ReturnRoutes, assignment.ReturnRoutes) {
		if len(record.Recovery.ReturnRoutes) != 0 {
			return empty, ErrOPNsenseNode
		}
		if err := verifyAssignment(); err != nil {
			return empty, err
		}
		record.Recovery.ReturnRoutes = assignment.ReturnRoutes
		if err := record.save(journal); err != nil {
			return empty, err
		}
	}
	verify := func() error {
		if record.Phase != "verified" && record.Recovery != nil && record.Recovery.due(time.Now()) {
			return ErrOPNsenseDeadline
		}
		return verifyAssignment()
	}
	return runOPNsenseGateway(ctx, journal, record, assignment, management, verify)
}

func opnsensePermitRenewed(previous, current domain.OPNsensePlanPermit) bool {
	if current.NodeFence <= previous.NodeFence || current.OperationID == previous.OperationID {
		return false
	}
	previous.NodeFence, previous.OperationID, previous.ExpiresAt = current.NodeFence, current.OperationID, current.ExpiresAt
	return reflect.DeepEqual(previous, current)
}

// A verified install can recover an unrecorded receipt under a new fence
// without mutating the native state. The old checkpoint stays durable until
// the new authorization and native observations have both been verified.
func renewVerifiedOPNsenseGateway(ctx context.Context, journal *nodeJournal, record opnsenseJournalRecord,
	assignment OPNsenseAssignment, management opnsense.ManagementPath, expiry time.Time, verify func() error,
) (OPNsenseInstallResult, error) {
	var empty OPNsenseInstallResult
	current, err := opnsense.ObserveGatewayBatch(ctx, assignment.Rules, true)
	if err != nil {
		return empty, err
	}
	p := assignment.Permit
	renewed := *record.Result
	renewed.NodeFence, renewed.OperationID, renewed.RulesDigest = p.NodeFence, p.OperationID, current[0].PFRulesDigest
	record.Permit, record.Result = p, &renewed
	if record.Recovery != nil && expiry.Before(record.Recovery.Deadline) {
		record.Recovery.Deadline = expiry
	}
	result, err := verifyOPNsenseActivation(ctx, journal, record, assignment, management, verify, current)
	if err != nil {
		return empty, err
	}
	if err := record.save(journal); err != nil {
		return empty, err
	}
	return result, nil
}

// Unstaged revisions advance contiguously. Staged revisions may skip targets
// only after the caller has verified the signed predecessor and bound its
// exact native journal digest; both require its applied gateways as pre-state.
func advancingOPNsenseRevision(record opnsenseJournalRecord, next OPNsenseAssignment) bool {
	verified, p := record.Permit, next.Permit
	if checkAuthorityPosition(next.AuthorityID, p.AuthorityEpoch, p.AuthorityGeneration) != nil {
		return false
	}
	sameAuthority := p.AuthorityEpoch == verified.AuthorityEpoch && p.AuthorityGeneration == verified.AuthorityGeneration &&
		(record.AuthorityID == "" && next.AuthorityID == "" || record.AuthorityID == next.AuthorityID)
	handover := authorityHandover(next.AuthorityID, record.AuthorityID, p.AuthorityEpoch, p.AuthorityGeneration)
	if !sameAuthority && !handover && !recoveredOPNsenseStageRevision(record, next) {
		return false
	}
	if record.Result == nil || record.Recovery == nil || verified.TargetRevision == 0 ||
		p.TargetRevision <= verified.TargetRevision || p.ExpectedCurrentRevision != verified.TargetRevision ||
		p.OperationID == verified.OperationID || p.NodeFence <= verified.NodeFence ||
		p.NodeRecoveryScope != verified.NodeRecoveryScope || p.ReleaseResourceID != verified.ReleaseResourceID || p.PlanHash == verified.PlanHash ||
		len(record.Recovery.Rules) != len(next.Rules) {
		return false
	}
	if next.StageStepID != "" {
		fence := record.StageAssignmentFence
		if fence == 0 {
			fence = 1
		}
		digest, err := digestOPNsenseStageValue(record)
		if record.StageStepID != next.StageStepID || next.StageAssignmentFence <= fence ||
			err != nil || next.StagePredecessorNativeDigest != digest {
			return false
		}
	} else if p.TargetRevision != verified.TargetRevision+1 || next.StagePredecessorNativeDigest != "" ||
		!handover && p.NodeFence != verified.NodeFence+1 {
		return false
	}
	// Every leased rule must start exactly where the verified revision left it.
	for i, rule := range next.Rules {
		if rule.Rule.UUID != record.Recovery.Rules[i].Rule.UUID || rule.Rule.Lease != record.Recovery.Rules[i].Rule.Lease ||
			rule.Rule.CurrentGateway != record.Recovery.Rules[i].Rule.TargetGateway {
			return false
		}
	}
	return true
}

func runOPNsenseGateway(ctx context.Context, journal *nodeJournal, record opnsenseJournalRecord, assignment OPNsenseAssignment,
	management opnsense.ManagementPath, verify func() error) (OPNsenseInstallResult, error) {
	var empty OPNsenseInstallResult
	if record.Phase == "restored" {
		return empty, ErrOPNsenseNode
	}
	if record.Phase == "restoring" {
		return empty, errors.Join(ErrOPNsenseNode, restoreOPNsenseGateway(ctx, journal, record, assignment))
	}
	// A complete active state may have survived a lost stdout reply or a crash
	// after the native reload. Re-verify it before returning or recording it.
	if active, err := opnsense.ObserveGatewayBatch(ctx, assignment.Rules, true); err == nil && record.Phase != "prepared" {
		return verifyOPNsenseActivation(ctx, journal, record, assignment, management, verify, active)
	}
	if record.Phase == "verified" {
		return empty, ErrOPNsenseNode
	}
	if record.Phase == "prepared" {
		current, err := opnsense.PrepareGatewayBatch(ctx, assignment.Rules)
		if err != nil || current.CandidateDigest != record.Candidate {
			return empty, errors.Join(ErrOPNsenseNode, err)
		}
	}
	if err := opnsense.VerifyIngressBoundary(ctx, assignment.Ingress, assignment.Rules); err != nil {
		return empty, err
	}
	if _, err := opnsense.CheckGatewayStates(ctx, assignment.Rules); err != nil {
		return empty, err
	}
	if err := opnsense.CheckGatewayPaths(ctx, assignment.Rules, true, assignment.ReturnRoutes); err != nil {
		return empty, err
	}
	path, err := opnsense.ObserveManagementPath(ctx, management, assignment.DataDevices)
	if err != nil || path != record.Path {
		return empty, opnsense.ErrManagementPath
	}
	record.Phase = "activating"
	if err := record.save(journal); err != nil {
		return empty, err
	}
	if err := verify(); err != nil {
		return empty, err
	}
	if err := opnsense.SetGatewayBatch(ctx, journal.lock, assignment.Rules, false); err != nil {
		record.Phase = "restoring"
		if errors.Is(err, opnsense.ErrGatewayConflict) {
			recordExternalConflict()
			record.Phase = "conflict"
		}
		return empty, errors.Join(err, record.save(journal))
	}
	if err := verify(); err != nil {
		return empty, errors.Join(err, restoreOPNsenseGateway(ctx, journal, record, assignment))
	}
	if err := opnsense.ReloadGatewayPF(ctx, journal.lock); err != nil {
		record.Phase = "restoring"
		return empty, errors.Join(err, record.save(journal))
	}
	active, err := opnsense.ObserveGatewayBatch(ctx, assignment.Rules, true)
	if err != nil {
		return empty, errors.Join(err, restoreOPNsenseGateway(ctx, journal, record, assignment))
	}
	return verifyOPNsenseActivation(ctx, journal, record, assignment, management, verify, active)
}

func verifyOPNsenseActivation(ctx context.Context, journal *nodeJournal, record opnsenseJournalRecord, assignment OPNsenseAssignment,
	management opnsense.ManagementPath, verify func() error, active []domain.OPNsenseRuleEvidence) (OPNsenseInstallResult, error) {
	var empty OPNsenseInstallResult
	fail := func(err error) (OPNsenseInstallResult, error) {
		if record.Phase == "activating" {
			err = errors.Join(err, restoreOPNsenseGateway(ctx, journal, record, assignment))
		}
		return empty, err
	}
	if err := verify(); err != nil {
		return fail(err)
	}
	if err := opnsense.VerifyIngressBoundary(ctx, assignment.Ingress, active); err != nil {
		return fail(err)
	}
	if _, err := opnsense.CheckGatewayStates(ctx, assignment.Rules); err != nil {
		return fail(err)
	}
	if err := opnsense.CheckGatewayPaths(ctx, assignment.Rules, true, assignment.ReturnRoutes); err != nil {
		return fail(err)
	}
	path, err := opnsense.ObserveManagementPath(ctx, management, assignment.DataDevices)
	if err != nil || path != record.Path {
		return fail(opnsense.ErrManagementPath)
	}
	if err := verify(); err != nil {
		return fail(err)
	}
	p := record.Permit
	result := OPNsenseInstallResult{PlanHash: p.PlanHash, TargetRevision: p.TargetRevision, OperationID: p.OperationID,
		NodeFence: p.NodeFence, RulesDigest: active[0].PFRulesDigest, Management: path}
	if record.Phase == "verified" {
		if *record.Result != result {
			return empty, ErrOPNsenseNode
		}
		return result, nil
	}
	record.Phase, record.Result = "verified", &result
	if err := record.save(journal); err != nil {
		return empty, err
	}
	if record.AuthorityID != "" {
		if err := recordAuthorityPosition(record.AuthorityID, p.AuthorityEpoch, p.AuthorityGeneration); err != nil {
			return empty, err
		}
	}
	return result, nil
}

func restoreOPNsenseGateway(ctx context.Context, journal *nodeJournal, record opnsenseJournalRecord, assignment OPNsenseAssignment) error {
	record.Phase, record.Result = "restoring", nil
	if err := record.save(journal); err != nil {
		return err
	}
	recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 22*time.Second)
	defer cancel()
	if err := opnsense.SetGatewayBatch(recovery, journal.lock, assignment.Rules, true); err != nil {
		if errors.Is(err, opnsense.ErrGatewayConflict) {
			recordExternalConflict()
			record.Phase = "conflict"
			err = errors.Join(err, record.save(journal))
		}
		return err
	}
	if err := opnsense.ReloadGatewayPF(recovery, journal.lock); err != nil {
		return err
	}
	active, err := opnsense.ObserveGatewayBatch(recovery, assignment.Rules, false)
	if err != nil {
		return err
	}
	if err := opnsense.VerifyIngressBoundary(recovery, assignment.Ingress, active); err != nil {
		return err
	}
	if _, err := opnsense.CheckGatewayStates(recovery, assignment.Rules); err != nil {
		return err
	}
	if err := opnsense.CheckGatewayPaths(recovery, active, false, assignment.ReturnRoutes); err != nil {
		return err
	}
	record.Phase = "restored"
	return record.save(journal)
}

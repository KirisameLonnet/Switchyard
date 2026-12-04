//go:build freebsd

package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"reflect"
	"slices"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
	"switchyard/internal/telemetry/pfstage"
)

type opnsensePolicyStage struct {
	Protection domain.RouteStagePermit         `json:"protection"`
	Activation *domain.SignedRouteStageReceipt `json:"activation,omitempty"`
	Guard      *preparedPFGuard                `json:"guard,omitempty"`
}

type preparedPFGuard struct {
	Change    domain.RouteStageGuardChange `json:"change"`
	Observed  string                       `json:"observedSha256,omitempty"`
	Recovered bool                         `json:"recovered,omitempty"`
}

func opnsenseStagedPolicyPermit(permit domain.RouteStagePermit, p domain.OPNsensePolicyPreparation) domain.OPNsensePlanPermit {
	r, model := permit.Assignment.Release, p.Program.Model
	expiry, _ := time.Parse(time.RFC3339Nano, permit.ExpiresAt)
	return domain.OPNsensePlanPermit{NodeRecoveryScope: permit.Target.Scope, OperationID: permit.OperationID,
		AuthorityEpoch: permit.Assignment.Epoch, AuthorityGeneration: permit.Assignment.AuthorityGeneration, NodeFence: permit.AttemptFence,
		ReleaseResourceID: r.ResourceID, ReleaseWorkID: r.WorkID, TargetRevision: r.Revision, InputGeneration: permit.Assignment.DeploymentInputGeneration(),
		ExpectedCurrentRevision: permit.Assignment.ExpectedRevision, PlanHash: r.PlanHash, ArtifactDigest: r.ArtifactDigest,
		ExpiresAt: expiry.UTC().Format(time.RFC3339), Leases: []domain.OPNsenseRuleLease{{UUID: model.Lease.AnchorUUID, Lease: model.Lease.ID}}}
}

func validStagedPFPolicyPermit(permit domain.RouteStagePermit, stage domain.NativeStage) bool {
	assignment := permit.Assignment
	return permit.Valid() && permit.Target.Platform == string(compiler.RoutePlatformOPNsense) &&
		permit.Target.Scope.NamespaceID == "root" && permit.Target.Stage == stage && assignment.TakeoverDigest == "" &&
		(assignment.PredecessorDigest != "" || assignment.Fence == 1 && assignment.ExpectedRevision == 0)
}

func (r opnsensePolicyRecord) stageDigests() (string, string, error) {
	observation, err := digestOPNsenseStageValue(r.Result)
	durable, journalErr := digestOPNsenseStageValue([]any{r.Permit, r.Stage.Protection, r.Management, r.PreparedAt, r.Deadline, r.Result})
	return observation, durable, errors.Join(err, journalErr)
}

func (r opnsensePolicyRecord) validStage() bool {
	if r.Stage == nil {
		return true
	}
	protect := r.Stage.Protection
	if !validStagedPFPolicyPermit(protect, domain.ProtectIngress) {
		return false
	}
	if r.Stage.Activation == nil {
		return r.Phase != "verified" && r.Stage.Guard == nil && validStagedPFRollback(protect.Assignment, r.Preparation, r.Previous) &&
			reflect.DeepEqual(r.Permit, opnsenseStagedPolicyPermit(protect, r.Preparation))
	}
	if guard := r.Stage.Guard; guard != nil && (!guard.Change.Valid() || !guard.Change.Matches(*r.Stage.Activation) ||
		guard.Observed != "" && !validJournalDigest(guard.Observed) ||
		guard.Recovered && (guard.Change.Action != "resume" || guard.Observed != "")) {
		return false
	}
	proof := r.Stage.Activation.Receipt
	activate := proof.Permit
	at, err := time.Parse(time.RFC3339Nano, proof.ObservedAt)
	observed, durable, digestErr := r.stageDigests()
	return err == nil && digestErr == nil && r.Phase == "verified" &&
		validStagedPFPolicyPermit(activate, domain.ActivateIngress) && activate.Assignment == protect.Assignment &&
		activate.ValidAt(at) && proof.SchemaVersion == domain.RouteStageReceiptVersion &&
		reflect.DeepEqual(r.Permit, opnsenseStagedPolicyPermit(activate, r.Preparation)) &&
		proof.ObservationDigest == observed && proof.JournalDigest == durable
}

func validStagedPFRollback(assignment domain.RouteStageAssignment, candidate domain.OPNsensePolicyPreparation, previous *opnsensePolicyRecord) bool {
	if assignment.PredecessorDigest == "" {
		if candidate.MeshLocal != nil {
			return previous != nil && matchesLegacyPFCheckpoint(*previous, candidate.MeshLocal)
		}
		return previous == nil
	}
	if previous == nil || previous.Stage == nil || previous.Stage.Activation == nil {
		return false
	}
	digest, err := previous.Stage.Activation.Digest()
	return err == nil && digest == assignment.PredecessorDigest
}

func matchesLegacyPFCheckpoint(old opnsensePolicyRecord, baseline *domain.OPNsenseMeshLocalBaseline) bool {
	i := baseline.Installation.Installation
	return old.Phase == "verified" && old.Stage == nil && old.Result != nil &&
		reflect.DeepEqual(old.Permit, i.Permit) && old.Result.RulesDigest == i.RulesDigest && old.Management == i.ManagementDigest &&
		reflect.DeepEqual(old.Preparation.Program, baseline.Program)
}

func verifyLegacyPFCheckpoint(ctx context.Context, old opnsensePolicyRecord, baseline *domain.OPNsenseMeshLocalBaseline, key ed25519.PrivateKey) error {
	if len(key) != ed25519.PrivateKeySize || !matchesLegacyPFCheckpoint(old, baseline) {
		return ErrOPNsenseNode
	}
	i := baseline.Installation.Installation
	signer := domain.NodeRecoverySigner{Scope: old.Permit.NodeRecoveryScope,
		PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	if err := baseline.Installation.Verify(i.AuthorityID, signer); err != nil {
		return err
	}
	observed, err := opnsense.ObservePolicy(ctx, old.Preparation)
	if err != nil || observed != old.Result.RulesDigest {
		return errors.Join(ErrOPNsenseNode, err)
	}
	return nil
}

func opnsenseStagedPolicyDevices(p domain.OPNsensePolicyPreparation) map[string]bool {
	devices := make(map[string]bool, len(p.Program.Model.Sources)+len(p.Program.Model.Egresses))
	model := p.Program.Model
	if p.Removal != nil {
		model = p.Removal.Predecessor.Model
	} else if p.WithdrawFrom != nil {
		model = p.WithdrawFrom.Model
	}
	for _, source := range model.Sources {
		devices[source.Device] = true
	}
	for _, egress := range model.Egresses {
		devices[egress.Gateway.Device] = true
	}
	return devices
}

func verifyPreparedPFPaths(ctx context.Context, plan *compiler.OPNsenseStagedPlan) error {
	defer pfstage.Step(ctx, pfstage.Recheck)()
	p := plan.Native.Policy
	digest := p.Digest()
	for _, expected := range plan.PreparedPaths {
		i := slices.IndexFunc(p.Program.Rules, func(rule domain.OPNsensePolicyRule) bool { return rule.UUID == expected.RuleUUID })
		if i < 0 {
			return ErrOPNsenseNode
		}
		seen, err := opnsense.ObservePreparedMeshRoute(ctx, p.Program.Rules[i], digest)
		if err != nil || seen != expected {
			return errors.Join(ErrOPNsenseNode, err)
		}
	}
	return nil
}

func checkPreparedPFPredecessor(ctx context.Context, old opnsensePolicyRecord, permit domain.RouteStagePermit,
	p domain.OPNsensePolicyPreparation, management string, key ed25519.PrivateKey,
) error {
	if old.Stage == nil || old.Stage.Activation == nil || old.Management != management {
		return ErrOPNsenseNode
	}
	signer := domain.NodeRecoverySigner{Scope: permit.Target.Scope,
		PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	if err := permit.Assignment.VerifyPredecessor(*old.Stage.Activation, signer); err != nil {
		return err
	}
	return checkPreparedPFNativeBase(ctx, old, p)
}

func checkPreparedPFNativeBase(ctx context.Context, old opnsensePolicyRecord, p domain.OPNsensePolicyPreparation) error {
	if protection := p.ContinuationProtection; protection != nil {
		previous, err := compiler.ComposePFLocalProgram(protection.Mesh, protection.PreviousLocal)
		if err != nil || !reflect.DeepEqual(previous, old.Preparation.Program) {
			return domain.ErrPFRetainedMeshChanged
		}
	} else if !reflect.DeepEqual(old.Preparation.MeshLocal, p.MeshLocal) ||
		old.Stage == nil || old.Stage.Activation == nil ||
		!reflect.DeepEqual(compiler.OPNsenseMeshStagedLocal(old.Preparation, *old.Stage.Activation), p.StagedLocal) {
		return ErrOPNsenseNode
	}
	if p.DNS != nil && !reflect.DeepEqual(old.Preparation.Program.DNS, p.DNS.Previous) ||
		p.DNS == nil && old.Preparation.Program.DNS != nil {
		return ErrOPNsenseNode
	}
	if p.ContinuationProtection != nil {
		return checkPreparedPFNativeGroup(ctx, old, p)
	}
	replaced := p.WithdrawFrom
	if p.Removal != nil {
		replaced = &p.Removal.Predecessor
	}
	if replaced != nil {
		if !reflect.DeepEqual(*replaced, old.Preparation.Program) {
			return ErrOPNsenseNode
		}
		return checkPreparedPFNativeGroup(ctx, old, p)
	}
	before, after := old.Preparation.Program.Model, p.Program.Model
	if before.Lease != after.Lease || !reflect.DeepEqual(before.Scope, after.Scope) {
		return ErrOPNsenseNode
	}
	if !reflect.DeepEqual(before.Sources, after.Sources) {
		// A signed successor may extend its protection to new hosts.
		// Every already protected host must keep its exact rule sequence.
		for _, source := range before.Sources {
			if !slices.Contains(after.Sources, source) {
				return ErrOPNsenseNode
			}
		}
		isPrior := func(rule domain.OPNsensePolicyRule) bool {
			return slices.ContainsFunc(before.Sources, func(source domain.OPNsensePolicySource) bool {
				return source.Device == rule.Device && source.Source == rule.Source
			})
		}
		var retained []domain.OPNsensePolicyRule
		for _, rule := range p.Program.Rules {
			if isPrior(rule) {
				retained = append(retained, rule)
			}
		}
		if !slices.EqualFunc(retained, old.Preparation.Program.Rules, func(a, b domain.OPNsensePolicyRule) bool {
			return reflect.DeepEqual(a, b)
		}) {
			return ErrOPNsenseNode
		}
	}
	return checkPreparedPFNativeGroup(ctx, old, p)
}

func checkPreparedPFNativeGroup(ctx context.Context, old opnsensePolicyRecord, p domain.OPNsensePolicyPreparation) error {
	_, held, err := observePreparedPFGuard(ctx, old)
	if err != nil {
		return err
	}
	group := old.Preparation.CandidateGroupDigest
	if held {
		group = old.Preparation.ProtectionGroupDigest
	}
	if p.GroupBeforeDigest != group || p.ExternalModelDigest != old.Preparation.ExternalModelDigest ||
		p.NativeUnmanagedDigest != old.Preparation.NativeUnmanagedDigest {
		return ErrOPNsenseNode
	}
	return nil
}

// PrepareOPNsenseMeshSuccessor captures a fresh baseline for the currently
// installed native program under the same lock used for installation.
// PrepareOPNsensePFContinuation reads and validates the exact signed native
// predecessor and proposed local slice before producing a preparation result.
func PrepareOPNsensePFContinuation(ctx context.Context, scope domain.NodeRecoveryScope, basis compiler.PFContinuationPreflight,
	local *domain.OPNsensePolicyProgram, management opnsense.ManagementPath, key ed25519.PrivateKey,
) (domain.OPNsensePolicyPreparation, error) {
	var empty domain.OPNsensePolicyPreparation
	permit := basis.Predecessor.Receipt.Permit
	if !stagedPFSignedReceipt(basis.Predecessor, permit, key) {
		return empty, domain.ErrPFContinuationInactive
	}
	prior, draft, err := compiler.PFContinuationDraft(scope, basis, local)
	if err != nil {
		return empty, err
	}
	journal, err := openNodeJournal(opnsense.GatewayJournalDirectory)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	old, err := readOPNsensePolicy(journal)
	if err != nil || old.Phase != "verified" || old.Stage == nil || old.Stage.Activation == nil ||
		!reflect.DeepEqual(*old.Stage.Activation, basis.Predecessor) || !reflect.DeepEqual(old.Preparation, prior) {
		return empty, errors.Join(domain.ErrPFContinuationInactive, err)
	}
	if err := requireOPNsenseWatch(journal); err != nil {
		return empty, err
	}
	path, err := opnsense.ObserveManagementPath(ctx, management, opnsenseStagedPolicyDevices(draft))
	if err != nil || old.Management != path {
		return empty, errors.Join(opnsense.ErrManagementPath, err)
	}
	fresh, err := opnsense.PrepareMeshPolicy(ctx, draft)
	if err != nil {
		return empty, err
	}
	if err := checkPreparedPFNativeBase(ctx, old, fresh); err != nil {
		return empty, err
	}
	return fresh, nil
}

func PrepareOPNsenseMeshSuccessor(ctx context.Context, input domain.OPNsenseMeshPreparation,
	program domain.OPNsensePolicyProgram, management opnsense.ManagementPath, key ed25519.PrivateKey,
) (domain.OPNsensePolicyPreparation, error) {
	var empty domain.OPNsensePolicyPreparation
	permit := input.Predecessor.Receipt.Permit
	if len(key) != ed25519.PrivateKeySize || !input.ValidFor(permit.Target.Scope) {
		return empty, ErrOPNsenseNode
	}
	journal, err := openNodeJournal(opnsense.GatewayJournalDirectory)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	old, err := readOPNsensePolicy(journal)
	if err != nil || old.Phase != "verified" || old.Stage == nil || old.Stage.Activation == nil ||
		!reflect.DeepEqual(*old.Stage.Activation, input.Predecessor) || !stagedPFSignedReceipt(input.Predecessor, permit, key) ||
		!reflect.DeepEqual(old.Preparation, input.Prior) {
		return empty, errors.Join(ErrOPNsenseNode, err)
	}
	if err := requireOPNsenseWatch(journal); err != nil {
		return empty, err
	}
	draft := domain.OPNsensePolicyPreparation{Program: program, MeshLocal: old.Preparation.MeshLocal,
		StagedLocal: compiler.OPNsenseMeshStagedLocal(old.Preparation, input.Predecessor)}
	if program.DNS != nil || old.Preparation.Program.DNS != nil {
		draft.DNS = &domain.OPNsenseDNSChange{Previous: old.Preparation.Program.DNS}
	}
	if len(input.WithdrawSources) != 0 {
		expected, err := compiler.OPNsenseMeshWithdrawalProgram(old.Preparation.Program, input.WithdrawSources)
		if err != nil || !reflect.DeepEqual(expected, program) {
			return empty, ErrOPNsenseNode
		}
		if program.Model.RemovalOf != "" {
			removal, err := compiler.OPNsenseMeshRemoval(old.Preparation, program)
			if err != nil {
				return empty, err
			}
			draft.Removal = &removal
		} else {
			draft.WithdrawFrom = &old.Preparation.Program
		}
	}
	devices := opnsenseStagedPolicyDevices(draft)
	path, err := opnsense.ObserveManagementPath(ctx, management, devices)
	if err != nil || path != old.Management {
		return empty, errors.Join(opnsense.ErrManagementPath, err)
	}
	fresh, err := opnsense.PrepareMeshPolicy(ctx, draft)
	if err != nil {
		return empty, err
	}
	if input.Probe == nil {
		if len(input.WithdrawSources) == 0 && input.DNS == nil && !reflect.DeepEqual(program, old.Preparation.Program) {
			return empty, ErrOPNsenseNode
		}
		if err := checkPreparedPFNativeBase(ctx, old, fresh); err != nil {
			return empty, err
		}
		return fresh, nil
	}
	if err := checkPreparedPFNativeGroup(ctx, old, fresh); err != nil {
		return empty, err
	}
	if err := verifyPreparedPFProbe(ctx, fresh, *input.Probe); err != nil {
		return empty, err
	}
	return fresh, nil
}

func verifyPreparedPFProbe(ctx context.Context, fresh domain.OPNsensePolicyPreparation, probe domain.OPNsenseMeshProbe) error {
	found := false
	for _, rule := range fresh.Program.Rules {
		if !probe.MatchesRule(rule) {
			continue
		}
		if _, err := opnsense.ObservePreparedMeshRoute(ctx, rule, fresh.Digest()); err != nil {
			return err
		}
		found = true
	}
	if !found {
		return ErrOPNsenseNode
	}
	return nil
}

// PrepareInitialOPNsenseMesh measures a candidate without writing the sealed
// neutral anchor or opening the candidate's pass rules.
func PrepareInitialOPNsenseMesh(ctx context.Context, job domain.PolicyPreparationJob,
	management opnsense.ManagementPath, key ed25519.PrivateKey,
) (domain.OPNsensePolicyPreparation, error) {
	var empty domain.OPNsensePolicyPreparation
	sealed, program, err := compiler.ProjectInitialOPNsenseMesh(job)
	if err != nil {
		return empty, err
	}
	journal, err := openNodeJournal(opnsense.GatewayJournalDirectory)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	if err := requireOPNsenseWatch(journal); err != nil {
		return empty, err
	}
	record, err := readOPNsensePolicy(journal)
	if err != nil {
		return empty, errors.Join(opnsense.ErrPolicyTargetOccupied, err)
	}
	devices := opnsenseStagedPolicyDevices(domain.OPNsensePolicyPreparation{Program: program})
	before, err := opnsense.ObserveManagementPath(ctx, management, devices)
	if err != nil {
		return empty, err
	}
	var fresh domain.OPNsensePolicyPreparation
	if initial := job.OPNsenseMesh.InitialLocal; initial != nil {
		baseline := &domain.OPNsenseMeshLocalBaseline{Installation: *initial, Program: sealed.Program}
		if !reflect.DeepEqual(record.Preparation, sealed) || before != record.Management {
			return empty, opnsense.ErrPolicyTargetOccupied
		}
		if err := verifyLegacyPFCheckpoint(ctx, record, baseline, key); err != nil {
			return empty, err
		}
		draft := domain.OPNsensePolicyPreparation{Program: program, MeshLocal: baseline}
		if program.DNS != nil {
			draft.DNS = &domain.OPNsenseDNSChange{}
		}
		fresh, err = opnsense.PrepareMeshPolicy(ctx, draft)
		if err != nil || fresh.GroupBeforeDigest != sealed.CandidateGroupDigest ||
			fresh.ExternalModelDigest != sealed.ExternalModelDigest || fresh.NativeUnmanagedDigest != sealed.NativeUnmanagedDigest {
			return empty, errors.Join(ErrOPNsenseNode, err)
		}
	} else {
		if record.Phase != "" {
			return empty, opnsense.ErrPolicyTargetOccupied
		}
		fresh, err = opnsense.ObserveBlankPolicyTarget(ctx, program)
		if err != nil || fresh.GroupBeforeDigest != sealed.GroupBeforeDigest || fresh.ExternalModelDigest != sealed.ExternalModelDigest ||
			fresh.NativeUnmanagedDigest != sealed.NativeUnmanagedDigest || !sealed.SameNativeBaseline(fresh) {
			return empty, errors.Join(ErrOPNsenseNode, err)
		}
	}
	if err := verifyPreparedPFProbe(ctx, fresh, *job.OPNsenseMesh.Probe); err != nil {
		return empty, err
	}
	after, err := opnsense.ObserveManagementPath(ctx, management, devices)
	if err != nil || after != before {
		return empty, errors.Join(opnsense.ErrManagementPath, err)
	}
	return fresh, nil
}

func protectPreparedPF(ctx context.Context, journal *nodeJournal, management *opnsense.ManagementPath, permit domain.RouteStagePermit,
	key ed25519.PrivateKey, artifact compiler.StagedRouteNodeArtifact, authorize func(context.Context) ([]byte, error),
) error {
	if management == nil || !validStagedPFPolicyPermit(permit, domain.ProtectIngress) || !permit.ValidAt(time.Now()) {
		return domain.ErrRouteStagePermit
	}
	ctx = opnsense.WithLockedPolicyReadback(ctx, journal.lock)
	plan := artifact.OPNsense
	p := *plan.Native.Policy
	verify := func() error {
		defer pfstage.Step(ctx, pfstage.Recheck)()
		raw, err := authorize(ctx)
		if err != nil {
			return err
		}
		next, _, err := compiler.VerifyAssignedStagedRoutePermit(raw, permit, time.Now())
		if err != nil || !reflect.DeepEqual(artifact, next) {
			return errors.Join(domain.ErrRouteStagePermit, err)
		}
		return nil
	}
	var legacy opnsenseJournalRecord
	found, err := journal.readRecord(opnsenseJournalName, opnsenseJournalLimit, &legacy)
	if err != nil || found && (!legacy.valid() || legacy.Phase != "restored") {
		return errors.Join(ErrOPNsenseNode, err)
	}
	record, err := readOPNsensePolicy(journal)
	if err != nil {
		return err
	}
	if err := requireOPNsenseWatch(journal); err != nil {
		return err
	}
	path, err := opnsense.ObserveManagementPath(ctx, *management, opnsenseStagedPolicyDevices(p))
	if err != nil {
		return err
	}
	var previous *opnsensePolicyRecord
	switch record.Phase {
	case "", "restored", "verified":
		if permit.Assignment.PredecessorDigest != "" {
			if err := checkPreparedPFPredecessor(ctx, record, permit, p, path, key); err != nil {
				return err
			}
			old := record
			previous = &old
		} else if p.MeshLocal != nil {
			if record.Management != path || p.GroupBeforeDigest != record.Preparation.CandidateGroupDigest ||
				p.ExternalModelDigest != record.Preparation.ExternalModelDigest || p.NativeUnmanagedDigest != record.Preparation.NativeUnmanagedDigest ||
				p.WithdrawFrom != nil || p.Removal != nil {
				return ErrOPNsenseNode
			}
			if err := verifyLegacyPFCheckpoint(ctx, record, p.MeshLocal, key); err != nil {
				return err
			}
			old := record
			previous = &old
		} else if record.Phase == "verified" || p.WithdrawFrom != nil || p.Removal != nil {
			return ErrOPNsenseNode
		}
		fresh, err := opnsense.PrepareMeshPolicy(ctx, p)
		if err != nil || opnsensePolicyPreparationMismatch(fresh, p) != "" {
			return errors.Join(ErrOPNsenseNode, err)
		}
	case "protecting":
		if record.Stage == nil || record.Stage.Protection.Assignment != permit.Assignment ||
			(!record.Stage.Protection.Equal(permit) && record.Stage.Protection.AttemptFence >= permit.AttemptFence) ||
			record.Management != path || !reflect.DeepEqual(record.Preparation, p) {
			return ErrOPNsenseNode
		}
		if err := opnsense.ObserveMeshPolicyBase(ctx, p); err != nil {
			return err
		}
		previous = record.Previous
	default:
		return ErrOPNsenseNode
	}
	if err := verifyPreparedPFPaths(ctx, plan); err != nil {
		return err
	}
	native := opnsenseStagedPolicyPermit(permit, p)
	expiry, _ := time.Parse(time.RFC3339, native.ExpiresAt)
	now := time.Now().UTC()
	if !now.Before(expiry) {
		return ErrOPNsenseDeadline
	}
	deadline := now.Add(90 * time.Second)
	if expiry.Before(deadline) {
		deadline = expiry
	}
	record = opnsensePolicyRecord{SchemaVersion: "switchyard.opnsense-policy-journal.v2", Phase: "protecting", Permit: native,
		Preparation: p, Management: path, PreparedAt: now, Deadline: deadline, Previous: previous,
		Stage: &opnsensePolicyStage{Protection: permit}}
	if err := verify(); err != nil {
		return err
	}
	if err := record.save(journal); err != nil {
		return err
	}
	err = opnsense.ProtectMeshPolicyTransition(ctx, journal.lock, p, verify)
	if err == nil {
		observed, observeErr := opnsense.ObserveManagementPath(ctx, *management, opnsenseStagedPolicyDevices(p))
		if observeErr == nil && path == observed {
			return nil
		}
		err = errors.Join(opnsense.ErrManagementPath, observeErr)
	}
	return restoreFailedStagedPF(ctx, journal, record, err)
}

func restoreFailedStagedPF(ctx context.Context, journal *nodeJournal, record opnsensePolicyRecord, err error) error {
	recovery, stop := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
	defer stop()
	return errors.Join(err, restoreOPNsensePolicy(pfstage.WithoutTrace(recovery), journal, record))
}

func recoverFailedPFActivation(ctx context.Context, journal *nodeJournal, held opnsensePolicyRecord, failure error) error {
	retryable := errors.Is(failure, domain.ErrRouteStagePermit) || errors.Is(failure, ErrOPNsenseDeadline) ||
		errors.Is(failure, context.DeadlineExceeded) || errors.Is(failure, context.Canceled)
	if held.Preparation.DNS != nil || !retryable || !time.Now().Before(held.Deadline) || requireOPNsenseWatch(journal) != nil {
		return restoreFailedStagedPF(ctx, journal, held, failure)
	}
	// An activation timeout does not invalidate the signed hold that
	// downstream stages used. Restore its exact blocks and drain states
	// before making that hold available for another activation.
	recovery, stop := context.WithDeadline(context.WithoutCancel(ctx), held.Deadline)
	defer stop()
	err := opnsense.ProtectMeshPolicyTransition(pfstage.WithoutTrace(recovery), journal.lock, held.Preparation, recovery.Err)
	if err == nil {
		err = recovery.Err()
	}
	if err == nil {
		err = held.save(journal)
	}
	if err != nil {
		return restoreFailedStagedPF(ctx, journal, held, errors.Join(failure, fmt.Errorf("restore staged PF protection: %w", err)))
	}
	return failure
}

func stagedPFSignedReceipt(proof domain.SignedRouteStageReceipt, permit domain.RouteStagePermit, key ed25519.PrivateKey) bool {
	return proof.Verify(permit, domain.NodeRecoverySigner{Scope: permit.Target.Scope,
		PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}) == nil
}

func restoredPFPolicyCheckpoint(record opnsensePolicyRecord) bool {
	if record.Phase != "verified" || record.Stage == nil || record.Stage.Activation == nil {
		return false
	}
	guard := record.Stage.Guard
	return guard == nil || guard.Change.Action == "resume" && guard.Observed != "" && !guard.Recovered
}

// PendingOPNsenseActivation reads the native checkpoint without applying rules.
// A verified resumed guard can prove a rollback, but cannot be used for
// success-receipt recovery.
func PendingOPNsenseActivation(scope domain.NodeRecoveryScope, key ed25519.PrivateKey) (*domain.SignedRouteStageReceipt, bool, error) {
	journal, err := openNodeJournal(opnsense.GatewayJournalDirectory)
	if err != nil {
		return nil, false, err
	}
	defer journal.close()
	record, err := readOPNsensePolicy(journal)
	if err != nil || !restoredPFPolicyCheckpoint(record) {
		return nil, false, err
	}
	proof := record.Stage.Activation
	p := proof.Receipt.Permit
	if p.Target.Scope != scope || len(key) != ed25519.PrivateKeySize || !stagedPFSignedReceipt(*proof, p, key) {
		return nil, false, domain.ErrRouteStageReceipt
	}
	return proof, record.Stage.Guard == nil, nil
}

func activatePreparedPF(ctx context.Context, journal *nodeJournal, management opnsense.ManagementPath, permit domain.RouteStagePermit,
	key ed25519.PrivateKey, artifact compiler.StagedRouteNodeArtifact, started time.Time, verify func() error,
) (_ domain.SignedRouteStageReceipt, resultErr error) {
	var empty domain.SignedRouteStageReceipt
	var readbackStarted, readbackFinished time.Time
	defer func() {
		state := "confirmed"
		if resultErr != nil {
			state = "failed"
		}
		if readbackFinished.IsZero() {
			log.Printf("pf_activation_timing operation=%s started_at=%s elapsed_ms=%d readback=not-run result=%s",
				permit.OperationID, started.UTC().Format(time.RFC3339Nano), time.Since(started).Milliseconds(), state)
			return
		}
		log.Printf("pf_activation_timing operation=%s started_at=%s readback_finished_at=%s elapsed_to_readback_ms=%d readback_ms=%d result=%s",
			permit.OperationID, started.UTC().Format(time.RFC3339Nano), readbackFinished.UTC().Format(time.RFC3339Nano),
			readbackFinished.Sub(started).Milliseconds(), readbackFinished.Sub(readbackStarted).Milliseconds(), state)
	}()
	record, err := readOPNsensePolicy(journal)
	if err != nil || record.Stage == nil || !validStagedPFPolicyPermit(permit, domain.ActivateIngress) ||
		record.Stage.Protection.Assignment != permit.Assignment || !reflect.DeepEqual(record.Preparation, *artifact.OPNsense.Native.Policy) {
		return empty, errors.Join(ErrOPNsenseNode, err)
	}
	ctx = opnsense.WithLockedPolicyReadback(ctx, journal.lock)
	p := record.Preparation
	devices := opnsenseStagedPolicyDevices(p)
	readback := func(ctx context.Context) (string, error) {
		readbackStarted = time.Now()
		digest, err := opnsense.ObservePolicy(ctx, p)
		readbackFinished = time.Now()
		if err != nil {
			return "", err
		}
		path, err := opnsense.ObserveManagementPath(ctx, management, devices)
		if err != nil || path != record.Management {
			return "", errors.Join(opnsense.ErrManagementPath, err)
		}
		return digest, nil
	}
	if record.Stage.Activation != nil {
		old := *record.Stage.Activation
		if stagedPFSignedReceipt(old, permit, key) {
			digest, err := readback(ctx)
			if err != nil || record.Result.RulesDigest != digest {
				return empty, errors.Join(ErrOPNsenseNode, err)
			}
			return old, verify()
		}
		return recoverPreparedPFReceipt(ctx, journal, record, permit, key, artifact, readback, verify)
	}
	if permit.RecoveryFrom != "" {
		return empty, domain.ErrRouteStagePermit
	}
	if record.Phase != "protecting" || !time.Now().Before(record.Deadline) {
		return empty, ErrOPNsenseDeadline
	}
	pin, ok := permit.LocalProtectionPin()
	protect := record.Stage.Protection
	if !ok || pin.Identity != protect.Target || pin.AttemptFence != protect.AttemptFence ||
		pin.AssignmentFence != protect.Assignment.Fence {
		return empty, domain.ErrRouteStagePermit
	}
	if err := verifyOPNsenseStagePreparations(ctx, journal, permit, key, artifact); err != nil {
		return empty, err
	}
	if _, err := opnsense.ObserveMeshPolicyTransition(ctx, p); err != nil {
		return empty, err
	}
	if err := requireOPNsenseWatch(journal); err != nil {
		return empty, err
	}
	path, err := opnsense.ObserveManagementPath(ctx, management, devices)
	if err != nil || path != record.Management {
		return empty, errors.Join(opnsense.ErrManagementPath, err)
	}
	held := record
	record.Phase = "activating"
	if err := record.save(journal); err != nil {
		return empty, err
	}
	deadline, _ := time.Parse(time.RFC3339Nano, permit.ExpiresAt)
	if record.Deadline.Before(deadline) {
		deadline = record.Deadline
	}
	verifyActive := func() error {
		if !time.Now().Before(deadline) {
			return ErrOPNsenseDeadline
		}
		return verify()
	}
	apply, stopApply := context.WithDeadline(ctx, deadline)
	defer stopApply()
	restore := func(message string, err error) error {
		return recoverFailedPFActivation(ctx, journal, held, fmt.Errorf("%s: %w", message, errors.Join(err, apply.Err())))
	}
	if err := opnsense.WritePolicy(apply, journal.lock, p, false, verifyActive); err != nil {
		return empty, restore("activate staged PF policy", err)
	}
	digest, err := readback(apply)
	if err != nil {
		return empty, restore("read back staged PF activation", err)
	}
	if err := verifyPreparedPFPaths(apply, artifact.OPNsense); err != nil {
		return empty, restore("verify staged PF paths", err)
	}
	if err := errors.Join(requireOPNsenseWatch(journal), verifyActive()); err != nil {
		return empty, restore("verify staged PF activation authority", err)
	}
	proof, err := savePreparedPFActivation(apply, journal, record, permit, key, digest)
	if err != nil {
		return empty, restore("record staged PF activation", err)
	}
	return proof, nil
}

func recoverPreparedPFReceipt(ctx context.Context, journal *nodeJournal, record opnsensePolicyRecord, permit domain.RouteStagePermit,
	key ed25519.PrivateKey, artifact compiler.StagedRouteNodeArtifact, readback func(context.Context) (string, error), verify func() error,
) (domain.SignedRouteStageReceipt, error) {
	var empty domain.SignedRouteStageReceipt
	old := *record.Stage.Activation
	prior := old.Receipt.Permit
	digest, err := old.Digest()
	if err != nil || permit.RecoveryFrom == "" || permit.RecoveryFrom != digest || record.Stage.Guard != nil ||
		prior.Assignment != permit.Assignment || prior.Target != permit.Target || prior.AttemptFence >= permit.AttemptFence ||
		!slices.Equal(prior.Prerequisites, permit.Prerequisites) || !stagedPFSignedReceipt(old, prior, key) {
		return empty, domain.ErrRouteStagePermit
	}
	if err := verifyOPNsenseStagePreparations(ctx, journal, permit, key, artifact); err != nil {
		return empty, err
	}
	native, err := readback(ctx)
	if err != nil || native != record.Result.RulesDigest {
		return empty, errors.Join(ErrOPNsenseNode, err)
	}
	if err := verifyPreparedPFPaths(ctx, artifact.OPNsense); err != nil {
		return empty, err
	}
	if err := errors.Join(requireOPNsenseWatch(journal), verify()); err != nil {
		return empty, err
	}
	record.PreparedAt = time.Now().UTC()
	record.Deadline, _ = time.Parse(time.RFC3339Nano, permit.ExpiresAt)
	return savePreparedPFActivation(ctx, journal, record, permit, key, native)
}

func savePreparedPFActivation(ctx context.Context, journal *nodeJournal, record opnsensePolicyRecord, permit domain.RouteStagePermit,
	key ed25519.PrivateKey, rulesDigest string,
) (domain.SignedRouteStageReceipt, error) {
	defer pfstage.Step(ctx, pfstage.PrepareReceipt)()
	var empty domain.SignedRouteStageReceipt
	native := opnsenseStagedPolicyPermit(permit, record.Preparation)
	expires, _ := time.Parse(time.RFC3339, native.ExpiresAt)
	if expires.Before(record.Deadline) {
		record.Deadline = expires
	}
	at := time.Now().UTC()
	if !at.Before(record.Deadline) {
		return empty, ErrOPNsenseDeadline
	}
	record.Permit = native
	record.Result = &OPNsenseInstallResult{ObservedAt: at, PlanHash: native.PlanHash, TargetRevision: native.TargetRevision,
		OperationID: native.OperationID, NodeFence: native.NodeFence, RulesDigest: rulesDigest, Management: record.Management}
	observed, durable, err := record.stageDigests()
	if err != nil {
		return empty, err
	}
	proof, err := domain.SignRouteStageReceipt(domain.RouteStageReceipt{SchemaVersion: domain.RouteStageReceiptVersion,
		Permit: permit, ObservedAt: at.Format(time.RFC3339Nano), ObservationDigest: observed, JournalDigest: durable}, key)
	if err != nil {
		return empty, err
	}
	record.Phase, record.Previous = "verified", nil
	record.Stage = &opnsensePolicyStage{Protection: record.Stage.Protection, Activation: &proof}
	if err := record.save(journal); err != nil {
		return empty, err
	}
	return proof, nil
}

func verifyPreparedPFProjection(raw []byte, permit domain.RouteStagePermit, record opnsensePolicyRecord, verifiedAt time.Time) (compiler.StagedRouteNodeArtifact, error) {
	artifact, _, err := compiler.VerifyAssignedStagedRoutePermit(raw, permit, verifiedAt)
	if err != nil || artifact.OPNsense == nil || artifact.OPNsense.Native.Policy == nil ||
		!reflect.DeepEqual(record.Preparation, *artifact.OPNsense.Native.Policy) {
		return compiler.StagedRouteNodeArtifact{}, errors.Join(domain.ErrRouteStageObservation, err)
	}
	return artifact, nil
}

func refreshPreparedPF(ctx context.Context, record opnsensePolicyRecord, management opnsense.ManagementPath, permit domain.RouteStagePermit,
	key ed25519.PrivateKey, authorize func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error),
) (domain.SignedRouteStageObservation, error) {
	var empty domain.SignedRouteStageObservation
	if record.Stage.Activation == nil || !stagedPFSignedReceipt(*record.Stage.Activation, permit, key) {
		return empty, domain.ErrRouteStageObservation
	}
	proof := *record.Stage.Activation
	at, _ := time.Parse(time.RFC3339Nano, proof.Receipt.ObservedAt)
	claimed, err := authorize(ctx, proof)
	if err != nil {
		return empty, err
	}
	artifact, err := verifyPreparedPFProjection(claimed, permit, record, at)
	if err != nil {
		return empty, err
	}
	digest, held, err := observePreparedPFGuard(ctx, record)
	if err != nil {
		return empty, errors.Join(domain.ErrRouteStageObservation, err)
	}
	if held {
		return empty, signRouteStageConflict(proof, domain.RoutedConflictDependency, digest, time.Now().UTC(), key)
	}
	if record.Stage.Guard != nil && record.Stage.Guard.Observed == "" {
		return empty, domain.ErrRouteStageObservation
	}
	path, err := opnsense.ObserveManagementPath(ctx, management, opnsenseStagedPolicyDevices(record.Preparation))
	if err != nil || path != record.Management {
		return empty, errors.Join(opnsense.ErrManagementPath, err)
	}
	if err := verifyPreparedPFPaths(ctx, artifact.OPNsense); err != nil {
		return empty, err
	}
	current, err := authorize(ctx, proof)
	if err != nil || !bytes.Equal(claimed, current) {
		return empty, errors.Join(domain.ErrRouteStageObservation, err)
	}
	receiptDigest, err := proof.Digest()
	if err != nil {
		return empty, err
	}
	sample := domain.RouteStageObservation{SchemaVersion: domain.RouteStageObservationVersion, Target: permit.Target,
		OperationID: permit.OperationID, ReceiptDigest: receiptDigest, ObservationDigest: proof.Receipt.ObservationDigest,
		ObservedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	if record.Stage.Guard != nil {
		sample.GuardChangeFence = record.Stage.Guard.Change.Fence
		sample.NativeGuardDigest = digest
	}
	return domain.SignRouteStageObservation(sample, key)
}

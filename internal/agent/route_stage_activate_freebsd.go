//go:build freebsd

package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
	"switchyard/internal/telemetry/pfstage"
)

const opnsenseActivationStageSchema = "switchyard.opnsense-route-activate-checkpoint.v2"

type opnsenseStageActivation struct {
	Schema          string                          `json:"schemaVersion"`
	Permit          domain.RouteStagePermit         `json:"permit"`
	SignerPublicKey string                          `json:"signerPublicKey"`
	NativeDigest    string                          `json:"nativeJournalSha256,omitempty"`
	Proof           *domain.SignedRouteStageReceipt `json:"proof,omitempty"`
}

func ActivateOPNsenseRouteIngress(ctx context.Context, management opnsense.ManagementPath, permit domain.RouteStagePermit,
	key ed25519.PrivateKey, authorize func(context.Context) ([]byte, error),
) (proofResult domain.SignedRouteStageReceipt, resultErr error) {
	started := time.Now()
	var empty domain.SignedRouteStageReceipt
	if ctx == nil || authorize == nil || !validOPNsenseStageActivation(permit) || len(key) != ed25519.PrivateKeySize {
		return empty, domain.ErrRouteStagePermit
	}
	if err := ensureOPNsenseJournalDirectory(); err != nil {
		return empty, err
	}
	journal, err := openRouteNodeJournal(opnsense.GatewayJournalDirectory, permit.Assignment, key)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	if permit.Assignment.PFContinuation != (domain.PFRouteContinuation{}) {
		pending, found, err := readPendingPFActivationFailure(journal, permit.Target.Scope, key)
		if err != nil {
			return empty, err
		}
		if found {
			if pending.Receipt.Permit.Equal(permit) {
				return pending, errPendingPFActivationFailure
			}
			return empty, errPendingPFActivationFailure
		}
		defer func() {
			if resultErr == nil || proofResult.Signature != "" || errors.Is(ctx.Err(), context.Canceled) {
				return
			}
			failure, err := SignOPNsenseActivationFailure(permit, key, resultErr)
			if err == nil {
				err = journal.savePendingPFActivationFailure(failure, key)
			}
			if err != nil {
				resultErr = errors.Join(resultErr, err)
				return
			}
			proofResult = failure
		}()
	}
	if !permit.ValidAt(time.Now()) {
		record, err := readOPNsensePolicy(journal)
		if err != nil {
			return empty, err
		}
		if record.Stage != nil && record.Stage.Activation != nil && stagedPFSignedReceipt(*record.Stage.Activation, permit, key) {
			return *record.Stage.Activation, nil
		}
	}
	file := opnsenseActivationStageFile(permit.Target.StepID, permit.Assignment.Fence)
	checkpoint, found, err := readOPNsenseStageActivation(journal, file)
	signer := base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	if err != nil || found && checkpoint.SignerPublicKey != signer {
		return empty, errors.Join(ErrOPNsenseNode, err)
	}
	if checkpoint.Proof != nil {
		if err := archiveOPNsenseStageActivation(journal, checkpoint); err != nil {
			return empty, err
		}
	}
	renew := found && !checkpoint.Permit.Equal(permit)
	if renew && !canRenewOPNsenseStageActivation(checkpoint, permit, time.Now()) {
		return empty, ErrOPNsenseNode
	}
	if checkpoint.Proof != nil && !permit.ValidAt(time.Now()) {
		return *checkpoint.Proof, nil
	}
	claimed, err := authorize(ctx)
	if err != nil {
		return empty, err
	}
	artifact, _, err := compiler.VerifyAssignedStagedRoutePermit(claimed, permit, time.Now())
	if err != nil {
		return empty, err
	}
	if artifact.OPNsense != nil && artifact.OPNsense.Native.Policy != nil {
		return activatePreparedPF(ctx, journal, management, permit, key, artifact, started, func() error {
			defer pfstage.Step(ctx, pfstage.Recheck)()
			current, err := authorize(ctx)
			if err != nil || !bytes.Equal(claimed, current) || !permit.ValidAt(time.Now()) {
				return errors.Join(domain.ErrRouteStagePermit, err)
			}
			return nil
		})
	}
	if permit.RecoveryFrom != "" {
		return empty, domain.ErrRouteStagePermit
	}
	assignment, err := opnsenseStageAssignment(permit, artifact.OPNsense)
	if err != nil {
		return empty, err
	}
	if permit.Assignment.PredecessorDigest != "" {
		previous, _, err := readOPNsenseStagePredecessor(journal, permit, key)
		if err != nil {
			return empty, err
		}
		assignment.StagePredecessorNativeDigest = previous.NativeDigest
		assignment.stageTakeover, err = nativeStageTakeover(journal, permit.Assignment, key)
		if err != nil {
			return empty, err
		}
		assignment.stageRouteAssignment = permit.Assignment
		assignment.stageRecoverySigner = domain.NodeRecoverySigner{Scope: permit.Target.Scope, PublicKey: signer}
	}
	expiry, err := time.Parse(time.RFC3339, assignment.Permit.ExpiresAt)
	if err != nil || !time.Now().Before(expiry) {
		return empty, domain.ErrRouteStagePermit
	}
	if err := opnsense.CheckGatewayMutationSupport(ctx); err != nil {
		return empty, err
	}
	if err := verifyOPNsenseStagePreparations(ctx, journal, permit, key, artifact); err != nil {
		return empty, err
	}
	if !found || renew {
		var previous opnsenseJournalRecord
		exists, err := journal.readRecord(opnsenseJournalName, opnsenseJournalLimit, &previous)
		retry := renew && previous.valid() && previous.Phase == "restored" && previous.StageStepID == permit.Target.StepID &&
			previous.Permit.NodeFence <= checkpoint.Permit.AttemptFence && opnsensePermitRenewed(previous.Permit, assignment.Permit)
		successor := !renew && previous.valid() && previous.Phase == "verified" && advancingOPNsenseRevision(previous, assignment)
		if err != nil || exists && !retry && !successor || !exists && permit.Assignment.PredecessorDigest != "" {
			return empty, ErrOPNsenseNode
		}
		if successor {
			old, _, err := readOPNsenseStagePredecessor(journal, permit, key)
			if err != nil {
				return empty, err
			}
			before := OPNsenseAssignment{Permit: previous.Permit, Rules: previous.Recovery.Rules, Ingress: previous.Recovery.Ingress}
			guard, _, _, observeErr := observeEffectiveOPNsenseGuard(ctx, journal, old, previous, before, key)
			if observeErr != nil || guard.Protected {
				return empty, errors.Join(ErrOPNsenseNode, observeErr)
			}
		}
		checkpoint = opnsenseStageActivation{Schema: opnsenseActivationStageSchema, Permit: permit, SignerPublicKey: signer}
		if err := journal.writeRecord(file, routeStageJournalLimit, checkpoint); err != nil {
			return empty, err
		}
	}
	reauthorize := func(ctx context.Context) (OPNsenseAssignment, error) {
		current, err := authorize(ctx)
		if err != nil || !bytes.Equal(claimed, current) || !permit.ValidAt(time.Now()) {
			return OPNsenseAssignment{}, errors.Join(domain.ErrRouteStagePermit, err)
		}
		return assignment, nil
	}
	result, err := applyOPNsenseGatewayLocked(ctx, journal, management, assignment, expiry, reauthorize)
	if err != nil {
		return empty, err
	}
	var native opnsenseJournalRecord
	present, err := journal.readRecord(opnsenseJournalName, opnsenseJournalLimit, &native)
	if err != nil || !present || !native.valid() || native.Phase != "verified" || native.StageStepID != permit.Target.StepID {
		return empty, ErrOPNsenseNode
	}
	unconfirmed := func(err error) (domain.SignedRouteStageReceipt, error) {
		if checkpoint.Proof == nil {
			err = errors.Join(err, restoreOPNsenseGateway(ctx, journal, native, assignment))
		}
		return empty, err
	}
	if err := verifyOPNsenseStagePreparations(ctx, journal, permit, key, artifact); err != nil {
		return unconfirmed(err)
	}
	if _, err := reauthorize(ctx); err != nil {
		return unconfirmed(err)
	}
	nativeDigest, err := digestOPNsenseStageValue(native)
	if err != nil {
		return unconfirmed(err)
	}
	if checkpoint.Proof != nil {
		if checkpoint.NativeDigest != nativeDigest {
			return empty, ErrOPNsenseNode
		}
		return *checkpoint.Proof, nil
	}
	checkpoint.NativeDigest = nativeDigest
	digest, err := checkpoint.digest()
	if err != nil {
		return unconfirmed(err)
	}
	observation, err := digestOPNsenseStageValue(result)
	if err != nil {
		return unconfirmed(err)
	}
	proof, err := signRouteStageReceipt(domain.RouteStageReceipt{SchemaVersion: domain.RouteStageReceiptVersion,
		Permit: permit, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano), ObservationDigest: observation, JournalDigest: digest}, key)
	if err != nil {
		return unconfirmed(err)
	}
	checkpoint.Proof = &proof
	if err := journal.writeRecord(file, routeStageJournalLimit, checkpoint); err != nil {
		return empty, err
	}
	if err := archiveOPNsenseStageActivation(journal, checkpoint); err != nil {
		return empty, err
	}
	return proof, nil
}

func SignOPNsenseActivationFailure(permit domain.RouteStagePermit, key ed25519.PrivateKey, cause error) (domain.SignedRouteStageReceipt, error) {
	code := domain.OPNsenseActivationNative
	var activePF *opnsense.ActivePFError
	switch {
	case errors.As(cause, &activePF):
		code = domain.OPNsenseActivationActivePF
	case errors.Is(cause, opnsense.ErrScopedConfig):
		code = domain.OPNsenseActivationScopedRule
	case errors.Is(cause, context.DeadlineExceeded), errors.Is(cause, ErrOPNsenseDeadline):
		code = domain.OPNsenseActivationDeadline
	case errors.Is(cause, opnsense.ErrManagementPath):
		code = domain.OPNsenseActivationManagement
	case errors.Is(cause, ErrJournal), errors.Is(cause, ErrOPNsenseNode), errors.Is(cause, domain.ErrRouteStagePermit):
		code = domain.OPNsenseActivationCheckpoint
	}
	summary := domain.OPNsenseActivationFailureSummary(code)
	if activePF != nil {
		summary += activePF.Diagnostics.String()
	}
	return signRouteStageReceipt(domain.RouteStageReceipt{
		SchemaVersion: domain.RouteStageReceiptVersion, Permit: permit, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano),
		FailureCode: code, FailureSummary: summary,
	}, key)
}

// JournalInterruptedPFActivation runs only during recovery. The watchdog
// must already have restored the exact signed predecessor. Re-read its PF
// rules under the native lock before recording the signed failure.
func JournalInterruptedPFActivation(ctx context.Context, permit domain.RouteStagePermit, key ed25519.PrivateKey) error {
	expiry, err := time.Parse(time.RFC3339Nano, permit.ExpiresAt)
	if ctx == nil || err != nil || time.Now().Before(expiry) || !validStagedPFPolicyPermit(permit, domain.ActivateIngress) ||
		permit.Assignment.PFContinuation == (domain.PFRouteContinuation{}) || permit.RecoveryFrom != "" ||
		len(key) != ed25519.PrivateKeySize {
		return domain.ErrRouteStagePermit
	}
	journal, err := openRouteNodeJournal(opnsense.GatewayJournalDirectory, permit.Assignment, key)
	if err != nil {
		return err
	}
	defer journal.close()
	record, err := readOPNsensePolicy(journal)
	if err != nil || !restoredPFPolicyCheckpoint(record) {
		return errors.Join(ErrOPNsenseNode, err)
	}
	return journal.saveInterruptedPFActivation(permit, *record.Stage.Activation, key, func() error {
		digest, err := opnsense.ObservePolicy(ctx, record.Preparation)
		if err != nil || digest != record.Result.RulesDigest {
			return errors.Join(ErrOPNsenseNode, err)
		}
		return nil
	})
}

// Only an expired, unsigned attempt can relinquish its local checkpoint to a
// higher fence of the same release. When native writes took place, their
// durable scoped inverse must have completed first.
func canRenewOPNsenseStageActivation(previous opnsenseStageActivation, next domain.RouteStagePermit, now time.Time) bool {
	permit := previous.Permit
	expiry, err := time.Parse(time.RFC3339Nano, permit.ExpiresAt)
	return err == nil && !now.Before(expiry) && previous.Proof == nil && next.ValidAt(now) &&
		permit.Target == next.Target && permit.Assignment == next.Assignment &&
		permit.AttemptFence < next.AttemptFence && permit.OperationID != next.OperationID
}

func RefreshOPNsenseRouteActivation(ctx context.Context, management opnsense.ManagementPath, permit domain.RouteStagePermit,
	key ed25519.PrivateKey, authorize func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error),
) (domain.SignedRouteStageObservation, error) {
	var empty domain.SignedRouteStageObservation
	if ctx == nil || authorize == nil || !validOPNsenseStageActivation(permit) || len(key) != ed25519.PrivateKeySize {
		return empty, domain.ErrRouteStageObservation
	}
	journal, err := openRouteNodeJournal(opnsense.GatewayJournalDirectory, permit.Assignment, key)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	return refreshOPNsenseRouteActivationLocked(ctx, journal, management, permit, key, authorize)
}

func refreshOPNsenseRouteActivationLocked(ctx context.Context, journal *nodeJournal, management opnsense.ManagementPath,
	permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error),
) (domain.SignedRouteStageObservation, error) {
	var empty domain.SignedRouteStageObservation
	policy, policyErr := readOPNsensePolicy(journal)
	if policyErr != nil {
		return empty, policyErr
	}
	if policy.Stage != nil && policy.Stage.Activation != nil && policy.Stage.Activation.Receipt.Permit.Target == permit.Target {
		return refreshPreparedPF(ctx, policy, management, permit, key, authorize)
	}
	checkpoint, found, err := readOPNsenseStageActivation(journal, opnsenseActivationStageFile(permit.Target.StepID, permit.Assignment.Fence))
	signer := base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	if err != nil || !found || checkpoint.Proof == nil || checkpoint.SignerPublicKey != signer || !checkpoint.Permit.Equal(permit) {
		return empty, errors.Join(domain.ErrRouteStageObservation, err)
	}
	var native opnsenseJournalRecord
	present, err := journal.readRecord(opnsenseJournalName, opnsenseJournalLimit, &native)
	if err != nil || !present || !native.valid() || native.Phase != "verified" || native.StageStepID != permit.Target.StepID {
		return empty, ErrOPNsenseNode
	}
	digest, err := digestOPNsenseStageValue(native)
	if err != nil || digest != checkpoint.NativeDigest {
		return empty, ErrOPNsenseNode
	}
	proof := *checkpoint.Proof
	claimed, err := authorize(ctx, proof)
	if err != nil {
		return empty, err
	}
	original, _ := time.Parse(time.RFC3339Nano, proof.Receipt.ObservedAt)
	artifact, _, err := compiler.VerifyAssignedStagedRoutePermit(claimed, permit, original)
	if err != nil {
		return empty, err
	}
	assignment, err := opnsenseStageAssignment(permit, artifact.OPNsense)
	if err != nil {
		return empty, err
	}
	verify := func() error {
		current, err := authorize(ctx, proof)
		if err != nil || !bytes.Equal(claimed, current) {
			return errors.Join(domain.ErrRouteStageObservation, err)
		}
		return nil
	}
	if sample, changed, err := refreshChangedOPNsenseGuard(ctx, journal, checkpoint, native, assignment, management, key, verify); changed || err != nil {
		return sample, err
	}
	if err := verifyOPNsenseStagePreparations(ctx, journal, permit, key, artifact); err != nil {
		return empty, err
	}
	active, err := opnsense.ObserveGatewayBatch(ctx, assignment.Rules, true)
	if err != nil {
		var conflict *opnsense.GatewayObservationConflict
		if errors.As(err, &conflict) {
			if err := verify(); err != nil {
				return empty, err
			}
			return empty, signRouteStageConflict(proof, domain.OPNsenseConflictGateway, conflict.Digest, conflict.ObservedAt, key)
		}
		return empty, err
	}
	result, err := verifyOPNsenseActivation(ctx, journal, native, assignment, management, verify, active)
	if err != nil {
		return empty, err
	}
	resultDigest, err := digestOPNsenseStageValue(result)
	if err != nil {
		return empty, err
	}
	receiptDigest, err := proof.Digest()
	sample := domain.RouteStageObservation{SchemaVersion: domain.RouteStageObservationVersion, Target: permit.Target,
		OperationID: permit.OperationID, ReceiptDigest: receiptDigest, ObservationDigest: resultDigest,
		ObservedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	if err != nil || !sample.Matches(proof) {
		return empty, domain.ErrRouteStageObservation
	}
	return domain.SignRouteStageObservation(sample, key)
}

func opnsenseStageAssignment(p domain.RouteStagePermit, plan *compiler.OPNsenseStagedPlan) (OPNsenseAssignment, error) {
	var empty OPNsenseAssignment
	if !validOPNsenseStageActivation(p) || plan == nil || len(plan.Native.Routes) == 0 || len(plan.ReturnPaths) != len(plan.Native.Routes) {
		return empty, domain.ErrRouteStagePermit
	}
	r := p.Assignment.Release
	expiry, _ := time.Parse(time.RFC3339Nano, p.ExpiresAt)
	native := domain.OPNsensePlanPermit{NodeRecoveryScope: p.Target.Scope, OperationID: p.OperationID,
		AuthorityEpoch: p.Assignment.Epoch, AuthorityGeneration: p.Assignment.AuthorityGeneration, NodeFence: p.AttemptFence,
		ReleaseResourceID: r.ResourceID, ReleaseWorkID: r.WorkID, TargetRevision: r.Revision, InputGeneration: r.InputGeneration,
		ExpectedCurrentRevision: p.Assignment.ExpectedRevision,
		PlanHash:                r.PlanHash, ArtifactDigest: r.ArtifactDigest, ExpiresAt: expiry.UTC().Format(time.RFC3339)}
	result := OPNsenseAssignment{AuthorityID: p.Assignment.AuthorityID, UnconfirmedInitial: true, StageStepID: p.Target.StepID, DataDevices: make(map[string]bool)}
	if p.Assignment.Fence > 1 {
		result.StageAssignmentFence = p.Assignment.Fence
	}
	for _, entry := range plan.Native.ManagedIngress {
		result.Ingress = append(result.Ingress, opnsense.IngressIdentity{Device: entry.Device, Source: entry.Source})
		result.DataDevices[entry.Device] = true
	}
	for i, route := range plan.Native.Routes {
		if len(route.Candidates) != 1 {
			return empty, domain.ErrRouteStagePermit
		}
		evidence := route.Candidates[0].Evidence
		rule := evidence.Rule
		returnPath := plan.ReturnPaths[i]
		if returnPath.RuleUUID != rule.UUID || returnPath.ReplySource != rule.Destination {
			return empty, domain.ErrRouteStagePermit
		}
		native.Leases = append(native.Leases, domain.OPNsenseRuleLease{UUID: rule.UUID, Lease: rule.Lease})
		result.Rules = append(result.Rules, evidence)
		result.ReturnRoutes = append(result.ReturnRoutes, returnPath.Route)
		result.DataDevices[rule.CurrentGateway.Device] = true
		result.DataDevices[rule.TargetGateway.Device] = true
	}
	if !opnsense.ValidGatewayReturnRoutes(result.Rules, result.ReturnRoutes) {
		return empty, domain.ErrRouteStagePermit
	}
	result.Permit = native
	return result, nil
}

func verifyOPNsenseStagePreparations(ctx context.Context, journal *nodeJournal, permit domain.RouteStagePermit,
	key ed25519.PrivateKey, artifact compiler.StagedRouteNodeArtifact,
) error {
	observers := map[domain.NativeStage]func(context.Context, compiler.StagedRouteNodeArtifact) (string, error){
		domain.PrepareEgress: observeOPNsenseRouteEgress, domain.PrepareReturn: observeOPNsenseRouteReturn,
		domain.ProtectIngress: observeOPNsenseProtectedIngress,
	}
	for _, pin := range permit.Prerequisites {
		if pin.Identity.Scope != permit.Target.Scope {
			continue
		}
		format, _ := readOnlyStageFormat(pin.Identity.Stage)
		observe := observers[pin.Identity.Stage]
		if observe == nil {
			return ErrOPNsenseNode
		}
		record, found, err := readOnlyStageJournal(journal, routeStageJournalFile(format.filePrefix, pin.Identity.StepID, pin.AssignmentFence), pin.Identity.Scope, key)
		previous := record.Proof.Receipt.Permit
		if err != nil || !found || previous.Assignment != permit.Assignment || previous.Target != pin.Identity ||
			previous.AttemptFence != pin.AttemptFence || previous.Assignment.Fence != pin.AssignmentFence {
			return errors.Join(ErrOPNsenseNode, err)
		}
		digest, err := record.Proof.Digest()
		if err != nil || digest != pin.ReceiptDigest {
			return ErrOPNsenseNode
		}
		current, err := observe(ctx, artifact)
		if err != nil || current != record.Proof.Receipt.ObservationDigest {
			return errors.Join(ErrOPNsenseNode, err)
		}
		delete(observers, pin.Identity.Stage)
	}
	if len(observers) != 0 {
		return ErrOPNsenseNode
	}
	return nil
}

func validOPNsenseStageActivation(p domain.RouteStagePermit) bool {
	return p.Valid() && p.Target.Platform == "opnsense" && p.Target.Stage == domain.ActivateIngress &&
		(p.Assignment.Fence == 1 && p.Assignment.ExpectedRevision == 0 && p.Assignment.PredecessorDigest == "" || p.Assignment.PredecessorDigest != "")
}

func opnsenseActivationStageFile(step string, fence uint64) string {
	return routeStageJournalFile("route-activate-", step, fence)
}

func readOPNsenseStageActivation(journal *nodeJournal, file string) (opnsenseStageActivation, bool, error) {
	var record opnsenseStageActivation
	found, err := journal.readRecord(file, routeStageJournalLimit, &record)
	if err != nil || !found {
		return record, found, err
	}
	signer, err := base64.RawURLEncoding.DecodeString(record.SignerPublicKey)
	if err != nil || len(signer) != ed25519.PublicKeySize || record.Schema != opnsenseActivationStageSchema ||
		!validOPNsenseStageActivation(record.Permit) || (record.Proof == nil) != (record.NativeDigest == "") {
		return opnsenseStageActivation{}, false, ErrJournal
	}
	if record.Proof != nil {
		digest, err := record.digest()
		identity := domain.NodeRecoverySigner{Scope: record.Permit.Target.Scope, PublicKey: record.SignerPublicKey}
		if err != nil || record.Proof.Verify(record.Permit, identity) != nil || digest != record.Proof.Receipt.JournalDigest {
			return opnsenseStageActivation{}, false, ErrJournal
		}
	}
	return record, true, nil
}

func (a opnsenseStageActivation) digest() (string, error) {
	if !validJournalDigest(a.NativeDigest) {
		return "", ErrJournal
	}
	a.Proof = nil
	return digestOPNsenseStageValue(a)
}

func finalizedOPNsenseStageActivation(journal *nodeJournal, native opnsenseJournalRecord) (bool, error) {
	fence := native.StageAssignmentFence
	if fence == 0 {
		fence = 1 // Existing initial journals predate assignment-specific paths.
	}
	stage, found, err := readOPNsenseStageActivation(journal, opnsenseActivationStageFile(native.StageStepID, fence))
	if err != nil || !found {
		return false, errors.Join(ErrJournal, err)
	}
	p, n := stage.Permit, native.Permit
	r := p.Assignment.Release
	if p.Assignment.Fence != fence || p.Target.StepID != native.StageStepID || p.Target.Scope != n.NodeRecoveryScope || p.OperationID != n.OperationID ||
		p.AttemptFence != n.NodeFence || p.Assignment.Epoch != n.AuthorityEpoch || p.Assignment.AuthorityGeneration != n.AuthorityGeneration ||
		r.PlanHash != n.PlanHash || r.WorkID != n.ReleaseWorkID || r.ResourceID != n.ReleaseResourceID ||
		r.Revision != n.TargetRevision || r.InputGeneration != n.InputGeneration || r.ArtifactDigest != n.ArtifactDigest {
		return false, ErrJournal
	}
	if stage.Proof == nil {
		return false, nil
	}
	digest, err := digestOPNsenseStageValue(native)
	if err != nil || digest != stage.NativeDigest {
		return false, ErrJournal
	}
	return true, nil
}

func digestOPNsenseStageValue(value any) (string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

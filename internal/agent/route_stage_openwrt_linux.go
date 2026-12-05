//go:build linux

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
	"reflect"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
)

type openWrtPolicyStage struct {
	Permit domain.RouteStagePermit         `json:"permit"`
	Proof  *domain.SignedRouteStageReceipt `json:"proof,omitempty"`
}

var (
	errOpenWrtActivationClaim   = errors.New("OpenWrt activation authorization")
	errOpenWrtActivationRecheck = errors.New("OpenWrt activation reauthorization")
)

func SignOpenWrtActivationFailure(permit domain.RouteStagePermit, key ed25519.PrivateKey, cause error) (domain.SignedRouteStageReceipt, error) {
	code := domain.OpenWrtActivationNative
	switch {
	case errors.Is(cause, errOpenWrtActivationRecheck):
		code = domain.OpenWrtActivationReauthorization
	case errors.Is(cause, errOpenWrtActivationClaim):
		code = domain.OpenWrtActivationAuthorization
	case errors.Is(cause, context.DeadlineExceeded), errors.Is(cause, ErrOpenWrtDeadline):
		code = domain.OpenWrtActivationDeadline
	case errors.Is(cause, openwrt.ErrManagementPath):
		code = domain.OpenWrtActivationManagement
	case errors.Is(cause, ErrJournal), errors.Is(cause, ErrOpenWrtWatch),
		errors.Is(cause, domain.ErrOpenWrtRoutedReceipt), errors.Is(cause, ErrOpenWrtOperation),
		errors.Is(cause, domain.ErrRouteStagePermit):
		code = domain.OpenWrtActivationCheckpoint
	}
	return domain.SignRouteStageReceipt(domain.RouteStageReceipt{
		SchemaVersion: domain.RouteStageReceiptVersion, Permit: permit, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano),
		FailureCode: code, FailureSummary: domain.OpenWrtActivationFailureSummary(code),
	}, key)
}

func openWrtStagePolicyPermit(permit domain.RouteStagePermit, plan compiler.OpenWrtPolicyCapabilities) domain.InitialBlockPermit {
	expires, _ := time.Parse(time.RFC3339Nano, permit.ExpiresAt)
	a, scope := permit.Assignment, permit.Target.Scope
	return domain.InitialBlockPermit{TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID,
		LeaseID: plan.Model.Lease.LeaseID, OperationID: permit.OperationID, Epoch: a.Epoch, PlanHash: a.Release.PlanHash,
		ExpiresAt: expires.UTC().Format(time.RFC3339), ReleaseResourceID: a.Release.ResourceID, ReleaseWorkID: a.Release.WorkID,
		TargetRevision: a.Release.Revision, ArtifactDigest: a.Release.ArtifactDigest, Platform: domain.InitialBlockOpenWrtPolicy,
		InputGeneration: a.Release.InputGeneration, PreviousRevision: a.ExpectedRevision}
}

func validOpenWrtStagePermit(permit domain.RouteStagePermit, stage domain.NativeStage) bool {
	return permit.Valid() && permit.Target.Platform == string(compiler.RoutePlatformOpenWrt) &&
		permit.Target.Scope.NamespaceID == "root" && permit.Target.Stage == stage && permit.Assignment.TakeoverDigest == ""
}

func (r openWrtPolicyRecord) stageDigests() (observation, journal string) {
	if r.Result == nil {
		return "", ""
	}
	native, _ := json.Marshal(r.Result)
	checkpoint, _ := json.Marshal([]any{r.Version, r.Permit, r.BootID, r.PreparedAt, r.Deadline, r.Result})
	nativeHash, journalHash := sha256.Sum256(native), sha256.Sum256(checkpoint)
	return hex.EncodeToString(nativeHash[:]), hex.EncodeToString(journalHash[:])
}

func (r openWrtPolicyRecord) validStage() bool {
	if r.Stage == nil {
		return true
	}
	stage := r.Stage
	if !validOpenWrtStagePermit(stage.Permit, domain.ActivateIngress) || r.Permit != openWrtStagePolicyPermit(stage.Permit, r.Plan) {
		return false
	}
	if r.Phase != "verified" {
		return stage.Proof == nil
	}
	if stage.Proof == nil {
		return false
	}
	proof := stage.Proof.Receipt
	observed, journal := r.stageDigests()
	at, err := time.Parse(time.RFC3339Nano, proof.ObservedAt)
	return err == nil && stage.Permit.ValidAt(at) && proof.Permit.Equal(stage.Permit) &&
		proof.SchemaVersion == domain.RouteStageReceiptVersion && proof.ObservationDigest == observed && proof.JournalDigest == journal
}

func (r *openWrtPolicyRecord) sealStage(stage openWrtPolicyStage, key ed25519.PrivateKey) error {
	observed, journal := r.stageDigests()
	proof, err := domain.SignRouteStageReceipt(domain.RouteStageReceipt{SchemaVersion: domain.RouteStageReceiptVersion,
		Permit: stage.Permit, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano), ObservationDigest: observed, JournalDigest: journal}, key)
	if err != nil {
		return err
	}
	stage.Proof = &proof
	r.Stage = &stage
	return nil
}

func observeOpenWrtStage(ctx context.Context, artifact compiler.StagedRouteNodeArtifact) (string, error) {
	if artifact.OpenWrt == nil {
		return "", domain.ErrRouteStagePermit
	}
	return openwrt.ObserveStagedPolicy(ctx, artifact.OpenWrt.Preparation)
}

func PrepareOpenWrtRouteStage(ctx context.Context, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context) ([]byte, error),
) (domain.SignedRouteStageReceipt, error) {
	if !validOpenWrtStagePermit(permit, permit.Target.Stage) || permit.Target.Stage == domain.ActivateIngress {
		return domain.SignedRouteStageReceipt{}, domain.ErrRouteStagePermit
	}
	if err := ensureOpenWrtJournal(); err != nil {
		return domain.SignedRouteStageReceipt{}, err
	}
	return prepareReadOnlyRouteStage(ctx, openWrtFW4JournalDir, permit.Target.Stage, permit, key, authorize, observeOpenWrtStage)
}

// OpenWrtReadinessSample is scoped to one polling pass. The three read-only
// stages may share one native measurement of the same signed projection, but
// each stage independently claims its artifact and signs the original time.
type OpenWrtReadinessSample struct {
	assignment domain.RouteStageAssignment
	digest     string
	at         time.Time
}

func (sample OpenWrtReadinessSample) reusable(assignment domain.RouteStageAssignment, now time.Time) bool {
	return sample.assignment == assignment && sample.digest != "" && !now.Before(sample.at) && now.Sub(sample.at) < 8*time.Second
}

func (sample *OpenWrtReadinessSample) Refresh(ctx context.Context, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error),
) (domain.SignedRouteStageObservation, error) {
	if !validOpenWrtStagePermit(permit, permit.Target.Stage) || permit.Target.Stage == domain.ActivateIngress {
		return domain.SignedRouteStageObservation{}, domain.ErrRouteStageObservation
	}
	next := *sample
	observation, err := refreshRouteStageAt(ctx, openWrtFW4JournalDir, permit.Target.Stage, permit, key, authorize,
		func(ctx context.Context, _ *nodeJournal, artifact compiler.StagedRouteNodeArtifact) (string, time.Time, error) {
			if next.reusable(permit.Assignment, time.Now()) {
				return next.digest, next.at, nil
			}
			digest, err := observeOpenWrtStage(ctx, artifact)
			next = OpenWrtReadinessSample{assignment: permit.Assignment, digest: digest, at: time.Now().UTC()}
			return next.digest, next.at, err
		})
	if err == nil {
		*sample = next
	}
	return observation, err
}

func ActivateOpenWrtRouteIngress(ctx context.Context, management openwrt.ManagementPath, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context) ([]byte, error),
) (domain.SignedRouteStageReceipt, error) {
	var empty domain.SignedRouteStageReceipt
	if ctx == nil || authorize == nil || len(key) != ed25519.PrivateKeySize || !validOpenWrtStagePermit(permit, domain.ActivateIngress) {
		return empty, domain.ErrRouteStagePermit
	}
	if err := ensureOpenWrtJournal(); err != nil {
		return empty, err
	}
	journal, err := openRouteNodeJournal(openWrtFW4JournalDir, permit.Assignment, key)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	previous, err := readOpenWrtPolicyRecord(journal)
	if err != nil {
		return empty, err
	}
	signer := domain.NodeRecoverySigner{Scope: permit.Target.Scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	if previous.Phase == "verified" && previous.Stage != nil {
		old := previous.Stage
		if old.Proof.Verify(old.Permit, signer) != nil {
			return empty, ErrJournal
		}
		replay := old.Permit.Equal(permit)
		if replay && !permit.ValidAt(time.Now()) {
			// The receiver decides whether this exact durable receipt is
			// still admissible. Replays never write native state.
			return *old.Proof, nil
		}
		if old.Permit.Assignment == permit.Assignment {
			if !replay && (old.Permit.AttemptFence >= permit.AttemptFence || old.Permit.Target != permit.Target) {
				return empty, domain.ErrRouteStagePermit
			}
		} else if permit.Assignment.VerifyPredecessor(*old.Proof, signer) != nil {
			return empty, domain.ErrRouteStagePermit
		}
	}
	if !permit.ValidAt(time.Now()) {
		return empty, domain.ErrRouteStagePermit
	}
	claimed, err := authorize(ctx)
	if err != nil {
		return empty, errors.Join(errOpenWrtActivationClaim, err)
	}
	artifact, _, err := compiler.VerifyStagedRoutePermit(claimed, permit, time.Now())
	if err != nil || artifact.OpenWrt == nil {
		return empty, errors.Join(domain.ErrRouteStagePermit, err)
	}
	plan := *artifact.OpenWrt
	if plan.PFRetirement != nil && (previous.Stage == nil || previous.Stage.Permit.Assignment != permit.Assignment) {
		if err := verifyOpenWrtRetirementPredecessor(ctx, previous, plan.PFRetirement, signer); err != nil {
			return empty, err
		}
	}
	if previous.Phase == "verified" && previous.Stage == nil && plan.MeshLocalNeutral != nil {
		if err := verifyLocalOpenWrtCheckpoint(ctx, previous, *plan.MeshLocalNeutral, plan.MeshLocalActive, signer); err != nil {
			return empty, err
		}
	}
	checked := 0
	for _, pin := range permit.Prerequisites {
		if pin.Identity.Scope != permit.Target.Scope {
			continue
		}
		format, supported := readOnlyStageFormat(pin.Identity.Stage)
		if !supported {
			return empty, domain.ErrRouteStagePermit
		}
		file := routeStageJournalFile(format.filePrefix, pin.Identity.StepID, pin.AssignmentFence)
		row, found, err := readOnlyStageJournal(journal, file, permit.Target.Scope, key)
		if err != nil || !found || !routeStageReceiptMatchesPin(row.Proof, permit.Assignment, pin) ||
			row.Measurement.ObservationDigest != plan.Preparation.RoutingDigest {
			return empty, errors.Join(domain.ErrRouteStagePermit, err)
		}
		checked++
	}
	if checked != 3 {
		return empty, domain.ErrRouteStagePermit
	}
	assignment := OpenWrtPolicyAssignment{Permit: openWrtStagePolicyPermit(permit, plan), Plan: plan}
	expiry, valid := validOpenWrtPolicyPermit(assignment.Permit, assignment.Plan, true)
	if !valid || !time.Now().Before(expiry) {
		return empty, domain.ErrRouteStagePermit
	}
	verify := func(ctx context.Context) (OpenWrtPolicyAssignment, error) {
		current, err := authorize(ctx)
		if err != nil || !bytes.Equal(claimed, current) || !permit.ValidAt(time.Now()) {
			return OpenWrtPolicyAssignment{}, errors.Join(errOpenWrtActivationRecheck, domain.ErrRouteStagePermit, err)
		}
		return assignment, nil
	}
	if _, err := applyOpenWrtPolicyLocked(ctx, management, assignment, expiry, verify, journal, &openWrtPolicyStage{Permit: permit}, key); err != nil {
		return empty, err
	}
	record, err := readOpenWrtPolicyRecord(journal)
	if err != nil || record.Stage == nil || record.Stage.Proof == nil || !record.Stage.Permit.Equal(permit) ||
		record.Stage.Proof.Verify(permit, signer) != nil {
		return empty, errors.Join(ErrJournal, err)
	}
	return *record.Stage.Proof, nil
}

func RefreshOpenWrtRouteActivation(ctx context.Context, management openwrt.ManagementPath, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error),
) (domain.SignedRouteStageObservation, error) {
	var empty domain.SignedRouteStageObservation
	if ctx == nil || authorize == nil || len(key) != ed25519.PrivateKeySize || !validOpenWrtStagePermit(permit, domain.ActivateIngress) {
		return empty, domain.ErrRouteStageObservation
	}
	journal, err := openRouteNodeJournal(openWrtFW4JournalDir, permit.Assignment, key)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	record, err := readOpenWrtPolicyRecord(journal)
	if err != nil || record.Stage == nil || record.Stage.Proof == nil || !record.Stage.Permit.Equal(permit) {
		return empty, errors.Join(ErrJournal, err)
	}
	proof := *record.Stage.Proof
	signer := domain.NodeRecoverySigner{Scope: permit.Target.Scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	if proof.Verify(permit, signer) != nil {
		return empty, ErrJournal
	}
	at, _ := time.Parse(time.RFC3339Nano, proof.Receipt.ObservedAt)
	observed, measuredAt, err := measureAuthorizedStage(ctx, permit, at,
		func(ctx context.Context) ([]byte, error) { return authorize(ctx, proof) },
		func(ctx context.Context, artifact compiler.StagedRouteNodeArtifact) (string, error) {
			if artifact.OpenWrt == nil || !reflect.DeepEqual(*artifact.OpenWrt, record.Plan) {
				return "", domain.ErrRouteStageObservation
			}
			rules, err := openwrt.ObservePolicyTransition(ctx, record.Plan.Preparation)
			if err != nil || rules != record.Result.Rules {
				if conflict := observeOpenWrtStageConflict(ctx, record.Plan.Preparation, proof, key); conflict != nil {
					return "", conflict
				}
				return "", errors.Join(openwrt.ErrFW4RoutedReadback, err)
			}
			if _, err := verifyOpenWrtPolicyManagement(ctx, management, record.Plan.Preparation, record.Management); err != nil {
				return "", err
			}
			return proof.Receipt.ObservationDigest, nil
		})
	if err != nil {
		return empty, err
	}
	digest, err := proof.Digest()
	if err != nil {
		return empty, err
	}
	observation := domain.RouteStageObservation{SchemaVersion: domain.RouteStageObservationVersion, Target: permit.Target,
		OperationID: permit.OperationID, ReceiptDigest: digest, ObservationDigest: observed, ObservedAt: measuredAt.Format(time.RFC3339Nano)}
	if !observation.Matches(proof) {
		return empty, domain.ErrRouteStageObservation
	}
	return domain.SignRouteStageObservation(observation, key)
}

func observeOpenWrtStageConflict(ctx context.Context, preparation domain.OpenWrtPolicyPreparation, proof domain.SignedRouteStageReceipt, key ed25519.PrivateKey) error {
	read := func() (string, error) {
		current, err := openwrt.ObservePolicyAnchor(ctx, preparation.Candidate.Program.Lease)
		return current.Forward.DefinitionsDigest, err
	}
	first, err := read()
	if err != nil || !validJournalDigest(first) || first == preparation.CandidateDefinitionsDigest {
		return nil
	}
	second, err := read()
	if err != nil || first != second {
		return nil
	}
	return signRouteStageConflict(proof, domain.RoutedConflictOwnedChain, second, time.Now(), key)
}
